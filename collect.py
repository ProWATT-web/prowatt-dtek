"""
collect.py — збирає графіки відключень ДТЕК КРЕМ у JSON (запускається в GitHub Actions).

Сайт ДТЕК захищений (Incapsula) і віддає дані лише справжньому браузеру, тому тут Playwright.
Результат (папка data/):
  schedule.json — {fetched_at, preset, fact}  (як на сторінці, без перетворень)
  catalog.json  — {fetched_at, cities: {місто: {вулиця: {будинок: "3.1"}}}}
  debug.json    — що знайдено/не знайдено (для діагностики)
"""
import asyncio
import json
import os
import random
import re
import sys
import time
from datetime import datetime, timezone

from playwright.async_api import async_playwright

BASE = os.getenv("DTEK_BASE", "https://www.dtek-krem.com.ua").rstrip("/")
OUT = sys.argv[1] if len(sys.argv) > 1 else "data"
CFG = json.load(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "config.json"), encoding="utf-8"))
KEM_BASE = os.getenv("DTEK_KEM_BASE", "https://www.dtek-kem.com.ua").rstrip("/")   # Київ (Київські електричні мережі)
UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36")
debug = {"started": datetime.now(timezone.utc).isoformat()}


# ---- приватність: адреси клієнтів у цьому репозиторії (він публічний) лише зашифровані ----
# Ключ — секрет WATCH_KEY репозиторію (hex, 64 символи) = OUTAGE_DATA_KEY бота. Без ключа адреси не читаються
# і не публікуються. Шифр: HMAC-SHA256 у режимі лічильника + HMAC-тег (лише стандартна бібліотека).
import base64
import hashlib
import hmac


def _kdf(key_hex, label):
    return hmac.new(bytes.fromhex(key_hex), label, hashlib.sha256).digest()


def _stream(key, nonce, n):
    out, i = bytearray(), 0
    while len(out) < n:
        out += hmac.new(key, nonce + i.to_bytes(8, "big"), hashlib.sha256).digest()
        i += 1
    return bytes(out[:n])


def enc_json(obj, key_hex):
    data = json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode()
    ke, km = _kdf(key_hex, b"enc"), _kdf(key_hex, b"mac")
    nonce = os.urandom(16)
    ct = bytes(a ^ b for a, b in zip(data, _stream(ke, nonce, len(data))))
    tag = hmac.new(km, nonce + ct, hashlib.sha256).digest()
    return base64.urlsafe_b64encode(nonce + ct + tag).decode()


def dec_json(blob, key_hex):
    raw = base64.urlsafe_b64decode(blob.strip().encode())
    nonce, ct, tag = raw[:16], raw[16:-32], raw[-32:]
    ke, km = _kdf(key_hex, b"enc"), _kdf(key_hex, b"mac")
    if not hmac.compare_digest(tag, hmac.new(km, nonce + ct, hashlib.sha256).digest()):
        raise ValueError("bad tag")
    data = bytes(a ^ b for a, b in zip(ct, _stream(ke, nonce, len(ct))))
    return json.loads(data.decode())


DATA_KEY = (os.getenv("WATCH_KEY") or "").strip()


def load_watch():
    """Список адрес, який зашифрував бот (watch.enc). Відкритий watch.json більше не приймаємо."""
    path = os.path.join(OUT, "watch.enc")
    if not os.path.exists(path):
        return []
    if not DATA_KEY:
        debug["watch"] = "немає ключа WATCH_KEY"
        return []
    try:
        data = dec_json(open(path, encoding="utf-8").read(), DATA_KEY)
        return data if isinstance(data, list) else []
    except Exception as exc:
        debug["watch"] = f"не вдалося розшифрувати ({type(exc).__name__})"
        return []


def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def norm(t):
    t = (t or "").lower().replace("’", "").replace("'", "")
    t = re.sub(r"[.,]", " ", t)
    return " ".join(w for w in t.split() if w not in {"м", "с", "смт", "місто", "село", "селище"})


def load(name):
    try:
        return json.load(open(os.path.join(OUT, name), encoding="utf-8"))
    except Exception:
        return None


def save(name, data):
    os.makedirs(OUT, exist_ok=True)
    with open(os.path.join(OUT, name), "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, separators=(",", ":"))


def group_of(entry):
    for r in (entry or {}).get("sub_type_reason") or []:
        m = re.search(r"(\d+)\.(\d)", str(r))
        if m:
            return f"{m.group(1)}.{m.group(2)}"
    return None


NOTICE_JS = r"""() => {
  const rx = /графік[а-яіїєґ’']*[^.]{0,60}не\s+(діє|діють|застосову[а-яіїєґ’']*|актуальн[а-яіїєґ’']*)|(діють|запроваджен[а-яіїєґ’']*|застосову[а-яіїєґ’']*|введен[а-яіїєґ’']*)\s+(екстрен|аварійн)[а-яіїєґ’']*\s+(відключ|вимкн)|(наразі|зараз|тимчасово)\s+(діють|застосовуються|запроваджен[а-яіїєґ’']*)[^.]{0,60}(аварійн|екстрен)|(екстрен|аварійн)[а-яіїєґ’']*\s+(відключ|вимкн)[а-яіїєґ’']*\s+(діють|застосовуються|запроваджен[а-яіїєґ’']*)/i;
  const info = /бажаєте|просимо ввести|введіть адресу|якщо немає світла|пошук адреси/i;
  const skip = ['SCRIPT', 'STYLE', 'NOSCRIPT', 'HEAD', 'TITLE'];
  let found = [];
  for (const el of document.querySelectorAll('body *')) {
    if (skip.includes(el.tagName) || el.children.length > 3) continue;
    const t = (el.innerText || '').replace(/\s+/g, ' ').trim();
    if (t.length >= 20 && t.length <= 400 && rx.test(t) && !info.test(t) && !found.includes(t)) found.push(t);
  }
  found = found.filter(t => !found.some(o => o !== t && t.includes(o))).slice(0, 5);
  const banners = [];
  for (const el of document.querySelectorAll('[class*=alert],[class*=notice],[class*=warning],[class*=attention],[class*=announce],[class*=banner],[class*=info-block],[class*=message]')) {
    const t = (el.innerText || '').replace(/\s+/g, ' ').trim();
    if (t.length >= 20 && t.length <= 500 && !/cookie/i.test(t) && !banners.includes(t)) banners.push(t);
  }
  const lines = (document.body.innerText || '').split('\n').map(x => x.trim())
      .filter(x => x.length >= 15 && x.length <= 300 && /аварій|екстрен|графік/i.test(x));
  return {notice: found, banners: banners.slice(0, 6), lines: [...new Set(lines)].slice(0, 15)};
}"""


async def post(page, fields, ajax, csrf):
    return await page.evaluate(
        """async ([fields, ajax, csrf]) => {
            const body = Object.entries(fields)
                .map(([k, v]) => encodeURIComponent(k) + '=' + encodeURIComponent(v)).join('&');
            const headers = {'Content-Type': 'application/x-www-form-urlencoded; charset=UTF-8',
                             'X-Requested-With': 'XMLHttpRequest'};
            if (csrf) headers['X-CSRF-Token'] = csrf;
            const r = await fetch(ajax, {method: 'POST', headers, body, credentials: 'same-origin'});
            const text = await r.text();
            try { return {status: r.status, json: JSON.parse(text)}; }
            catch (e) { return {status: r.status, text: text.slice(0, 300)}; }
        }""", [fields, ajax, csrf])


TIME_RX = re.compile(r"(\d{1,2}):(\d{2})\s+(\d{2})\.(\d{2})\.(\d{4})")


def classify(reason):
    """Тип відключення за текстом причини на сайті ДТЕК."""
    t = (reason or "").lower()
    if re.search(r"екстрен|без\s+застосування", t):
        return "emergency"          # аварійне без графіка
    if re.search(r"ремонт|аварій", t):
        return "repair"             # аварійні ремонтні роботи
    if re.search(r"стабіліз|згідно\s+граф|погодинн", t):
        return "planned"            # за графіком
    return "other" if t else None


def parse_status(entry):
    """Поточне відключення будинку з запису getHomeNum. Назви полів сайт не документує,
    тому читаємо гнучко й віддаємо сирий запис (raw) для діагностики."""
    entry = entry if isinstance(entry, dict) else {}
    texts = [v for v in entry.values() if isinstance(v, str)]
    reason = next((v for v in texts if re.search(r"відключення|ремонт|аварій|екстрен", v, re.I)), "")
    start = next((v for k, v in entry.items() if isinstance(v, str) and re.search(r"start|begin|початок", k, re.I)), "")
    end = next((v for k, v in entry.items() if isinstance(v, str) and re.search(r"end|finish|restor|recover|кінець", k, re.I)), "")
    if not start or not end:
        times = TIME_RX.findall(json.dumps(entry, ensure_ascii=False))
        fmt = lambda t: "%02d:%s %s.%s.%s" % (int(t[0]), t[1], t[2], t[3], t[4])
        if not start and times:
            start = fmt(times[0])
        if not end and len(times) > 1:
            end = fmt(times[1])
    kind = classify(reason)
    return {"kind": kind, "active": bool(kind or start), "reason": reason, "start": start, "end": end}


_LATIN = str.maketrans("abcehiokmptxy", "авсеніокмртху")


def norm_house(text):
    t = (text or "").lower().translate(_LATIN)
    return re.sub(r"[\s\-.]", "", t).replace("буд", "")


def is_kyiv(w):
    return str(w.get("region") or "") == "kem" or norm(w.get("city")) == "київ"


async def kem_ready(page):
    await page.goto(KEM_BASE + "/ua/shutdowns", wait_until="domcontentloaded", timeout=90000)
    for _ in range(20):                              # чекаємо, поки сторінка завантажить DisconSchedule
        ok = await page.evaluate("() => typeof DisconSchedule !== 'undefined' && !!DisconSchedule")
        if ok:
            break
        await page.wait_for_timeout(1500)
    csrf = await page.evaluate("() => (document.querySelector('meta[name=csrf-token]') || {}).content || null")
    ajax = await page.evaluate("() => (document.querySelector('meta[name=ajaxUrl]') || {}).content || '/ua/ajax'")
    return ajax, csrf


async def collect_kem(ctx, watch):
    """Київ (dtek-kem.com.ua): список вулиць (раз на кілька днів) і поточні відключення для станцій зі списку.
    Міста на цьому сайті немає — лише вулиця й будинок."""
    items, errors = [], []
    prev = load("streets_kem.json") or {}
    age_h = 1e9
    if prev.get("fetched_at"):
        try:
            age_h = (time.time() - datetime.fromisoformat(prev["fetched_at"]).timestamp()) / 3600
        except ValueError:
            pass
    need_streets = not prev.get("streets") or age_h > CFG.get("kem_streets_max_age_hours", 72)
    if not watch and not need_streets:
        return items, errors
    page = await ctx.new_page()
    try:
        ajax, csrf = await kem_ready(page)
        debug["kem_ajax"] = ajax
        if watch:                                       # графік Києва для станцій, які стежимо
            try:
                sched = await page.evaluate(
                    "() => (typeof DisconSchedule !== 'undefined' && DisconSchedule) "
                    "? {preset: DisconSchedule.preset, fact: DisconSchedule.fact} : null")
                if sched and (sched.get("preset") or sched.get("fact")):
                    save("schedule_kem.json", {"fetched_at": now(), "preset": sched.get("preset"),
                                               "fact": sched.get("fact")})
                    fdata = ((sched.get("fact") or {}).get("data")) or {}
                    first = sorted(fdata)[0] if fdata else None
                    debug["kem_fact_days"] = len(fdata)
                    debug["kem_fact_groups"] = list((fdata.get(first) or {}).keys())[:8] if first else None
                else:
                    debug["kem_schedule"] = "порожній"
            except Exception as exc:
                debug["kem_schedule_error"] = f"{type(exc).__name__}"
        if need_streets:
            r = await post(page, {"method": "getStreets"}, ajax, csrf)
            streets = (r.get("json") or {}).get("streets") or []
            debug["kem_streets_status"] = r.get("status")
            debug["kem_streets"] = len(streets)
            if isinstance(streets, list) and streets:
                save("streets_kem.json", {"fetched_at": now(), "streets": streets})
        by_street = {}
        for w in watch:
            by_street.setdefault(w.get("street"), []).append(w)
        for street, ws in by_street.items():
            try:
                r = await post(page, {
                    "method": "getHomeNum", "data[0][name]": "street", "data[0][value]": street,
                    "data[1][name]": "updateFact", "data[1][value]": time.strftime("%d.%m.%Y+%H:%M")},
                    ajax, csrf)
                houses = (r.get("json") or {}).get("data") or {}
                if not houses:
                    errors.append(f"Київ, {street}: порожня відповідь ({r.get('status')})")
                    continue
                for w in ws:
                    hq = norm_house(w.get("house"))
                    key = next((k for k in houses if norm_house(k) == hq), None)
                    if key is None:
                        errors.append(f"Київ, {street}, {w.get('house')}: будинку немає у відповіді ДТЕК")
                        continue
                    entry = houses[key]
                    st = parse_status(entry)
                    items.append({"station": w.get("station"), "city": "м. Київ",
                                  "street": street, "house": key, "group": group_of(entry), **st, "raw": entry})
            except Exception as exc:
                errors.append(f"Київ, {street}: {type(exc).__name__}")
            await asyncio.sleep(CFG.get("pause_seconds", 0.5) + random.random() * 0.3)
    except Exception as exc:
        errors.append(f"Київ: {type(exc).__name__}: {str(exc)[:120]}")
    finally:
        await page.close()
    return items, errors


def _street_key(t):
    t = re.sub(r"\b(вулиця|вул|провулок|пров|проспект|просп|бульвар|бульв|площа|пл|узвіз|шосе)\b\.?", " ", (t or "").lower())
    return norm(t)


async def fill_wanted(page, ajax, csrf, wants):
    """Додає до каталогу будинки лише тих вулиць, на яких стоять наші станції (а не всі вулиці міста).
    Назви міста й вулиці беремо з відповіді сайту (getStreets), порівнюємо без урахування «вул.»/«м.»."""
    import difflib
    res = await post(page, {"method": "getStreets"}, ajax, csrf)
    site = (res.get("json") or {}).get("streets") or {}
    if not site:
        debug["fill_wanted"] = "getStreets порожній"
        return
    cat = load("catalog.json") or {}
    cities = cat.get("cities") or {}
    done, added = set(), 0
    for w in wants:
        key = (norm(w["city"]), _street_key(w["street"]))
        if key in done:
            continue
        done.add(key)
        cands = sorted([c for c in site if norm(c) == norm(w["city"])], key=lambda c: 0 if c.strip().lower().startswith("м") else 1)
        found = None
        for c in cands:
            names = site[c] if isinstance(site[c], list) else list(site[c])
            by_key = {_street_key(n): n for n in names}
            k = _street_key(w["street"])
            if k in by_key:
                found = (c, by_key[k])
            else:
                m = difflib.get_close_matches(k, list(by_key), 1, 0.88)
                if m:
                    found = (c, by_key[m[0]])
            if found:
                break
        if not found:
            debug.setdefault("fill_wanted_miss", []).append(f"станція {w.get('station')}")
            continue
        city, street = found
        r = await post(page, {
            "method": "getHomeNum", "data[0][name]": "city", "data[0][value]": city,
            "data[1][name]": "street", "data[1][value]": street,
            "data[2][name]": "updateFact", "data[2][value]": time.strftime("%d.%m.%Y+%H:%M")},
            ajax, csrf)
        houses = (r.get("json") or {}).get("data") or {}
        got = {h: g for h, e in houses.items() if (g := group_of(e))}
        if got:
            cities.setdefault(city, {})[street] = got
            added += 1
        else:
            debug.setdefault("fill_wanted_empty", []).append(f"станція {w.get('station')}")
        await asyncio.sleep(CFG.get("pause_seconds", 0.5))
    debug["fill_wanted"] = {"запитано": len(done), "додано": added}
    if added:
        save("catalog.json", {"fetched_at": cat.get("fetched_at") or now(), "cities": cities})


async def collect_status(page, ajax, csrf, ctx=None):
    """Поточні відключення для адрес зі списку watch (станції, які стежимо): Київщина і Київ."""
    watch = load_watch() or CFG.get("watch") or []             # watch.enc кладе workflow зі входу бота (зашифровано)
    watch = [w for w in watch if isinstance(w, dict) and w.get("city") and w.get("street") and w.get("house")]
    wants = [w for w in watch if w.get("want") and not is_kyiv(w)]       # станції, чиї вулиці ще не в каталозі
    watch = [w for w in watch if not w.get("want")]
    kem_watch = [w for w in watch if is_kyiv(w)]
    watch = [w for w in watch if not is_kyiv(w)]
    if wants:
        try:
            await fill_wanted(page, ajax, csrf, wants)
        except Exception as exc:
            debug["fill_wanted_error"] = type(exc).__name__
    items, errors = [], []
    by_street = {}
    for w in watch:
        by_street.setdefault((w.get("city"), w.get("street")), []).append(w)
    for (city, street), ws in by_street.items():
        try:
            r = await post(page, {
                "method": "getHomeNum", "data[0][name]": "city", "data[0][value]": city,
                "data[1][name]": "street", "data[1][value]": street,
                "data[2][name]": "updateFact", "data[2][value]": time.strftime("%d.%m.%Y+%H:%M")},
                ajax, csrf)
            houses = (r.get("json") or {}).get("data") or {}
            if not houses:
                errors.append(f"{city}, {street}: порожня відповідь ({r.get('status')})")
                continue
            for w in ws:
                entry = houses.get(str(w.get("house")))
                if entry is None:
                    errors.append(f"{city}, {street}, {w.get('house')}: будинку немає у відповіді")
                    continue
                st = parse_status(entry)
                items.append({"station": w.get("station"), "city": city, "street": street,
                              "house": w.get("house"), "group": group_of(entry), **st, "raw": entry})
        except Exception as exc:
            errors.append(f"{city}, {street}: {type(exc).__name__}")
        await asyncio.sleep(CFG.get("pause_seconds", 0.5) + random.random() * 0.3)
    if ctx is not None:
        try:
            k_items, k_errors = await collect_kem(ctx, kem_watch)
            items += k_items
            errors += k_errors
        except Exception as exc:
            errors.append(f"Київ: {type(exc).__name__}")
    debug["status_items"] = len(items)
    if errors:
        debug["status_errors"] = len(errors)          # самі тексти містять адреси — лише в зашифрованому status.json
    if items or not errors:
        if DATA_KEY:
            payload = {"items": items}
            if errors:
                payload["errors"] = errors[:20]
            save("status.json", {"fetched_at": now(), "enc": enc_json(payload, DATA_KEY)})
        else:
            debug["status"] = "немає ключа WATCH_KEY — status.json без адрес"
            save("status.json", {"fetched_at": now(), "items_count": len(items)})


async def main():
    for legacy in ("watch.json",):                       # старі відкриті файли з адресами — не публікуємо
        try:
            os.remove(os.path.join(OUT, legacy))
        except OSError:
            pass
    async with async_playwright() as pw:
        browser = await pw.chromium.launch(
            headless=True, args=["--disable-blink-features=AutomationControlled", "--no-sandbox"])
        ctx = await browser.new_context(user_agent=UA, locale="uk-UA", timezone_id="Europe/Kyiv",
                                        viewport={"width": 1366, "height": 900})
        page = await ctx.new_page()
        await page.goto(BASE + "/ua/shutdowns", wait_until="domcontentloaded", timeout=90000)

        data = None
        for _ in range(30):                       # до ~60 с чекаємо, поки пройде перевірка браузера
            data = await page.evaluate(
                """() => (typeof DisconSchedule !== 'undefined' && DisconSchedule)
                    ? {keys: Object.keys(DisconSchedule), preset: DisconSchedule.preset, fact: DisconSchedule.fact}
                    : null""")
            if data and (data.get("preset") or data.get("fact")):
                break
            await page.wait_for_timeout(2000)
        html = await page.content()
        if not (data and (data.get("preset") or data.get("fact"))):
            # запасний варіант: JSON просто лежить у тексті сторінки
            dec = json.JSONDecoder()
            found = {}
            for name in ("preset", "fact"):
                m = re.search(r"DisconSchedule\.%s\s*=\s*" % name, html)
                if m:
                    try:
                        found[name], _ = dec.raw_decode(html[m.end():])
                    except ValueError:
                        pass
            if found:
                data = found
        debug["discon_keys"] = (data or {}).get("keys") if isinstance(data, dict) else None
        names = sorted(set(re.findall(r"DisconSchedule\.(\w+)", html)))
        debug["discon_names_in_html"] = names[:20]
        debug["mentions"] = [re.sub(r"\s+", " ", html[max(0, m.start() - 60):m.start() + 160])
                             for m in list(re.finditer(r"DisconSchedule|\"fact\"|\"preset\"", html))[:4]]
        debug["window_hints"] = await page.evaluate(
            """() => Object.keys(window).filter(k => /discon|schedule|fact|preset|outage/i.test(k)).slice(0, 15)""")
        debug["title"] = await page.title()
        debug["html_len"] = len(html)
        debug["incapsula_in_html"] = "incapsula" in html.lower()
        debug["schedule_found"] = bool(data and (data.get("preset") or data.get("fact")))
        try:
            found = await page.evaluate(NOTICE_JS)
        except Exception as exc:
            found = {"notice": [], "banners": [], "lines": [], "error": type(exc).__name__}
        debug["notice_candidates"] = found
        texts = (found.get("notice") or []) + (found.get("banners") or []) + (found.get("lines") or [])
        emergency_txt = next((t for t in texts if re.search(r"екстрен", t, re.I) and re.search(r"не\s+діють", t, re.I)), None)
        if not emergency_txt and not debug["schedule_found"]:
            # графіка на сторінці немає, а про екстрені відключення написано — це той самий випадок
            emergency_txt = next((t for t in texts if re.search(r"екстрен", t, re.I)), None)
        save("notice.json", {"fetched_at": now(), "emergency": bool(emergency_txt),
                             "schedule_found": debug["schedule_found"], "text": (emergency_txt or "")[:300]})
        if debug["schedule_found"]:
            save("schedule.json", {"fetched_at": now(), "preset": data.get("preset"), "fact": data.get("fact"),
                                   "notice": found.get("notice") or []})
        else:
            debug["html_head"] = re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", html))[:300]

        csrf = await page.evaluate("() => (document.querySelector('meta[name=csrf-token]') || {}).content || null")
        ajax = await page.evaluate("() => (document.querySelector('meta[name=ajaxUrl]') || {}).content || '/ua/ajax'")
        debug.update(csrf_found=bool(csrf), ajax=ajax)

        try:
            await collect_status(page, ajax, csrf, ctx)
        except Exception as exc:
            debug["status_fail"] = type(exc).__name__

        prev = load("catalog.json") or {}
        age_h = 1e9
        if prev.get("fetched_at"):
            age_h = (time.time() - datetime.fromisoformat(prev["fetched_at"]).timestamp()) / 3600
        need = (os.getenv("FORCE_CATALOG", "").lower() == "true" or not prev.get("cities")
                or age_h > CFG.get("catalog_max_age_hours", 20))
        debug["catalog_refresh"] = need
        if need:
            # ручний запуск (force_catalog) лише доповнює каталог відсутніми вулицями; повне оновлення — за віком
            fill = os.getenv("FORCE_CATALOG", "").lower() == "true" and bool(prev.get("cities"))
            debug["catalog_fill"] = fill
            await build_catalog(page, ajax, csrf, prev, fill)
        await browser.close()
    save("debug.json", debug)
    print(json.dumps(debug, ensure_ascii=False, indent=1))
    # Коли діють екстрені відключення (за наказом Укренерго), ДТЕК прибирає графік зі сторінки.
    # Це не збій збирача: статуси за адресами все одно зібрано й мають бути опубліковані.
    status_ok = "status_fail" not in debug and (debug.get("status_items") or 0) > 0
    if not debug["schedule_found"]:
        if status_ok:
            print("Графіка на сторінці немає (екстрені відключення?), статуси зібрано — публікуємо без нього")
        else:
            sys.exit(1)


async def build_catalog(page, ajax, csrf, prev, fill=False):
    res = await post(page, {"method": "getStreets"}, ajax, csrf)
    streets = (res.get("json") or {}).get("streets") or {}
    debug["streets_status"] = res.get("status")
    debug["site_cities"] = len(streets)
    if not streets:
        debug["streets_raw"] = str(res)[:300]
        return
    wanted = {norm(c) for c in CFG["cities"]}
    cities = {k: v for k, v in streets.items() if norm(k) in wanted}
    debug["cities_matched"] = list(cities.keys())
    out = dict((prev.get("cities") or {}))
    errors = 0
    sample = None
    for city, names in cities.items():
        out.setdefault(city, {})
        todo = [n for n in names if not out[city].get(n)] if fill else list(names)   # fill: лише вулиці, яких бракує
        if fill:
            debug.setdefault("fill_missing", {})[city] = len(todo)
        for street in todo:
            try:
                r = await post(page, {
                    "method": "getHomeNum", "data[0][name]": "city", "data[0][value]": city,
                    "data[1][name]": "street", "data[1][value]": street,
                    "data[2][name]": "updateFact", "data[2][value]": time.strftime("%d.%m.%Y+%H:%M")},
                    ajax, csrf)
                houses = (r.get("json") or {}).get("data") or {}
                if sample is None and houses:
                    k = next(iter(houses))
                    sample = {"street": street, "house": k, "entry": houses[k]}
                if houses:
                    out[city][street] = {h: g for h, e in houses.items() if (g := group_of(e))}
            except Exception as exc:
                errors += 1
                debug.setdefault("errors", []).append(f"{street}: {type(exc).__name__}")
                if errors > 40:
                    break
            await asyncio.sleep(CFG.get("pause_seconds", 0.5) + random.random() * 0.3)
    debug["houses_sample"] = sample
    debug["streets_total"] = sum(len(v) for v in out.values())
    if debug["streets_total"]:
        save("catalog.json", {"fetched_at": now(), "cities": out})


asyncio.run(main())
