#!/usr/bin/env python3
"""
PotatoNetworkBot — Lightweight Network Monitoring Telegram Bot
"""

import asyncio
import logging
import os
import re
import socket
import sqlite3
import subprocess
from contextlib import contextmanager
from datetime import datetime

from telegram import Update
from telegram.ext import Application, CommandHandler, ContextTypes

# ── Configuration ─────────────────────────────────────────────────────────────

BOT_TOKEN       = os.environ["BOT_TOKEN"]
SUBNET          = os.environ.get("SUBNET", "192.168.1.0/24")
ALLOWED_USER_ID = int(os.environ.get("ALLOWED_USER_ID", "0"))
DB_PATH         = "/data/network_monitor.db"

SCAN_INTERVAL      = 60   # seconds between background network scans
PING_CONT_INTERVAL = 30   # seconds between continuous ping samples

logging.basicConfig(
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    level=logging.INFO,
)
log = logging.getLogger("PotatoBot")

# ── Authorization ─────────────────────────────────────────────────────────────

def _is_authorized(update: Update) -> bool:
    if ALLOWED_USER_ID == 0:
        log.warning("ALLOWED_USER_ID is not set — all requests are being rejected.")
        return False
    return update.effective_user.id == ALLOWED_USER_ID

# ── Database ──────────────────────────────────────────────────────────────────

@contextmanager
def get_db():
    conn = sqlite3.connect(DB_PATH, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def init_db() -> None:
    with get_db() as conn:
        conn.executescript("""
            CREATE TABLE IF NOT EXISTS devices (
                ip         TEXT PRIMARY KEY,
                hostname   TEXT    NOT NULL DEFAULT '',
                first_seen TEXT    NOT NULL,
                last_seen  TEXT    NOT NULL,
                status     TEXT    NOT NULL DEFAULT 'online'
            );
            CREATE TABLE IF NOT EXISTS events (
                id         INTEGER PRIMARY KEY AUTOINCREMENT,
                ip         TEXT NOT NULL,
                event_type TEXT NOT NULL,
                timestamp  TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS ping_log (
                id         INTEGER PRIMARY KEY AUTOINCREMENT,
                ip         TEXT    NOT NULL,
                latency_ms REAL,
                timestamp  TEXT    NOT NULL
            );
            CREATE TABLE IF NOT EXISTS monitored_ips (
                ip          TEXT    PRIMARY KEY,
                chat_id     INTEGER NOT NULL,
                last_status TEXT    NOT NULL DEFAULT 'online'
            );
        """)
    log.info("Database ready at %s", DB_PATH)

# ── Networking ────────────────────────────────────────────────────────────────

def _scan_network_blocking(subnet: str) -> list[dict]:
    """Run nmap -sn and return a list of {ip, hostname} dicts."""
    try:
        proc = subprocess.run(
            ["nmap", "-sn", subnet, "--host-timeout", "15s", "-T4"],
            capture_output=True, text=True, timeout=120,
        )
        devices      = []
        current_ip   = ""
        current_host = ""
        for line in proc.stdout.splitlines():
            m = re.match(r"Nmap scan report for (.+)", line)
            if m:
                raw          = m.group(1).strip()
                ip_in_parens = re.search(r"\((\d+\.\d+\.\d+\.\d+)\)", raw)
                if ip_in_parens:
                    current_ip   = ip_in_parens.group(1)
                    current_host = raw[: raw.index("(")].strip()
                else:
                    current_ip   = raw
                    current_host = ""
            elif "Host is up" in line and current_ip:
                if not current_host:
                    try:
                        current_host = socket.gethostbyaddr(current_ip)[0]
                    except OSError:
                        current_host = ""
                devices.append({"ip": current_ip, "hostname": current_host})
                current_ip = current_host = ""
        return devices
    except Exception as exc:
        log.error("nmap scan failed: %s", exc)
        return []


def _ping_once_blocking(ip: str) -> float | None:
    try:
        proc = subprocess.run(
            ["ping", "-c", "1", "-W", "2", ip],
            capture_output=True, text=True, timeout=5,
        )
        if proc.returncode == 0:
            m = re.search(r"time=([\d.]+)\s*ms", proc.stdout)
            if m:
                return float(m.group(1))
        return None
    except Exception:
        return None


async def scan_network() -> list[dict]:
    loop = asyncio.get_running_loop()
    return await loop.run_in_executor(None, _scan_network_blocking, SUBNET)


async def ping_once(ip: str) -> float | None:
    loop = asyncio.get_running_loop()
    return await loop.run_in_executor(None, _ping_once_blocking, ip)

# ── Background Tasks ──────────────────────────────────────────────────────────

_cont_ping_task: asyncio.Task | None = None
_cont_ping_ip:   str | None          = None


async def network_monitor_loop(app: Application) -> None:
    log.info("Monitor loop starting — establishing baseline …")

    with get_db() as conn:
        rows = conn.execute("SELECT ip FROM devices").fetchall()
    known_ips: set[str] = {r["ip"] for r in rows}

    if not known_ips:
        log.info("Empty DB — running silent baseline scan …")
        initial_devices = await scan_network()
        now = _now()
        with get_db() as conn:
            for dev in initial_devices:
                conn.execute(
                    "INSERT OR IGNORE INTO devices(ip,hostname,first_seen,last_seen,status)"
                    " VALUES(?,?,?,?,'online')",
                    (dev["ip"], dev["hostname"], now, now),
                )
                known_ips.add(dev["ip"])
        log.info("Baseline complete: %d devices recorded", len(known_ips))

    while True:
        await asyncio.sleep(SCAN_INTERVAL)
        try:
            devices     = await scan_network()
            now         = _now()
            current_ips = {d["ip"] for d in devices}

            with get_db() as conn:

                # ── New-device detection ───────────────────────────────────
                for dev in devices:
                    ip = dev["ip"]
                    if ip not in known_ips:
                        hostname = dev["hostname"] or ip
                        conn.execute(
                            "INSERT OR IGNORE INTO devices"
                            "(ip,hostname,first_seen,last_seen,status)"
                            " VALUES(?,?,?,?,'online')",
                            (ip, hostname, now, now),
                        )
                        conn.execute(
                            "INSERT INTO events(ip,event_type,timestamp)"
                            " VALUES(?,'new_device',?)",
                            (ip, now),
                        )
                        known_ips.add(ip)
                        log.info("New device found: %s (%s)", ip, hostname)
                        chat_ids = {
                            r["chat_id"]
                            for r in conn.execute(
                                "SELECT DISTINCT chat_id FROM monitored_ips"
                            ).fetchall()
                        }
                        for cid in chat_ids:
                            try:
                                await app.bot.send_message(
                                    chat_id=cid,
                                    text=(
                                        f"🆕 New device detected!\n"
                                        f"IP: {ip}\n"
                                        f"Hostname: {hostname}\n"
                                        f"Time: {now} UTC"
                                    ),
                                )
                            except Exception as exc:
                                log.warning("Could not notify chat %s: %s", cid, exc)
                    else:
                        conn.execute(
                            "UPDATE devices SET last_seen=?, status='online',"
                            " hostname=COALESCE(NULLIF(?,''),hostname) WHERE ip=?",
                            (now, dev["hostname"], ip),
                        )

                # Mark absent devices offline
                for ip in known_ips - current_ips:
                    conn.execute(
                        "UPDATE devices SET status='offline' WHERE ip=?", (ip,)
                    )

                # ── Monitored-IP status changes ────────────────────────────
                for row in conn.execute(
                    "SELECT ip, chat_id, last_status FROM monitored_ips"
                ).fetchall():
                    ip          = row["ip"]
                    chat_id     = row["chat_id"]
                    last_status = row["last_status"]
                    new_status  = "online" if ip in current_ips else "offline"
                    if new_status == last_status:
                        continue
                    conn.execute(
                        "UPDATE monitored_ips SET last_status=? WHERE ip=?",
                        (new_status, ip),
                    )
                    conn.execute(
                        "INSERT INTO events(ip,event_type,timestamp) VALUES(?,?,?)",
                        (ip, new_status, now),
                    )
                    emoji = "✅" if new_status == "online" else "🔴"
                    try:
                        await app.bot.send_message(
                            chat_id=chat_id,
                            text=(
                                f"{emoji} Alert: {ip} is now {new_status}\n"
                                f"Time: {now} UTC"
                            ),
                        )
                    except Exception as exc:
                        log.warning("Could not send alert for %s: %s", ip, exc)

        except asyncio.CancelledError:
            break
        except Exception as exc:
            log.error("Monitor loop error: %s", exc)


async def continuous_ping_loop(ip: str) -> None:
    log.info("Continuous ping started → %s", ip)
    while True:
        try:
            latency = await ping_once(ip)
            now     = _now()
            with get_db() as conn:
                conn.execute(
                    "INSERT INTO ping_log(ip,latency_ms,timestamp) VALUES(?,?,?)",
                    (ip, latency, now),
                )
            log.debug("Ping %s → %s ms", ip, latency)
            await asyncio.sleep(PING_CONT_INTERVAL)
        except asyncio.CancelledError:
            break
        except Exception as exc:
            log.error("Continuous ping error: %s", exc)
            await asyncio.sleep(PING_CONT_INTERVAL)
    log.info("Continuous ping stopped → %s", ip)

# ── Helpers ───────────────────────────────────────────────────────────────────

def _now() -> str:
    return datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S")


def _valid_ip(ip: str) -> bool:
    return bool(re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", ip))


def _ip_sort_key(ip: str) -> list[int]:
    try:
        return list(map(int, ip.split(".")))
    except ValueError:
        return [0, 0, 0, 0]

# ── Command Handlers ──────────────────────────────────────────────────────────

async def cmd_list(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not _is_authorized(update):
        return
    await update.message.reply_text(
        "📋 PotatoNetworkBot — All Commands\n\n"
        "🔍 /scan — scan network and show all active devices\n\n"
        "🚨 /alert {IP} — monitor an IP, get notified when it goes offline or online\n\n"
        "📊 /info — show event history for all monitored IPs\n\n"
        "🏓 /ping {IP} — single ping to an IP, returns latency\n\n"
        "▶️ /continuous {IP} — start continuous ping every 30s, stored to DB\n\n"
        "⏹ /continuousStop — stop the running continuous ping\n\n"
        "📈 /log — show latest ping results from current or last continuous session\n\n"
        "📡 Automatic alerts (no command needed):\n"
        "  • Device goes offline or comes back online\n"
        "  • New unknown device joins the network\n"
    )


async def cmd_scan(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not _is_authorized(update):
        return
    await update.message.reply_text(
        f"🔍 Scanning {SUBNET}… (may take up to 30s)"
    )
    devices = await scan_network()
    if not devices:
        await update.message.reply_text("⚠️ No devices found or scan failed.")
        return
    sorted_devices = sorted(devices, key=lambda d: _ip_sort_key(d["ip"]))
    lines = [f"📡 Active Devices on {SUBNET} — {len(devices)} found\n"]
    for d in sorted_devices:
        host = d["hostname"] or "—"
        lines.append(f"• {d['ip']}  —  {host}")
    await update.message.reply_text("\n".join(lines))


async def cmd_alert(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not _is_authorized(update):
        return
    if not context.args:
        await update.message.reply_text(
            "Usage: /alert {IP}\nExample: /alert 192.168.1.50"
        )
        return
    ip = context.args[0].strip()
    if not _valid_ip(ip):
        await update.message.reply_text("❌ Invalid IP address.")
        return
    chat_id = update.effective_chat.id
    await update.message.reply_text(
        f"🔍 Checking current status of {ip}…"
    )
    latency     = await ping_once(ip)
    init_status = "online" if latency is not None else "offline"
    emoji       = "✅" if init_status == "online" else "🔴"
    with get_db() as conn:
        conn.execute(
            "INSERT OR REPLACE INTO monitored_ips(ip, chat_id, last_status)"
            " VALUES(?,?,?)",
            (ip, chat_id, init_status),
        )
    await update.message.reply_text(
        f"✅ Now monitoring {ip}\n"
        f"Current status: {emoji} {init_status}\n"
        f"You will receive an alert whenever its status changes."
    )


async def cmd_info(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not _is_authorized(update):
        return
    chat_id = update.effective_chat.id
    with get_db() as conn:
        monitored = conn.execute(
            "SELECT ip, last_status FROM monitored_ips WHERE chat_id=?",
            (chat_id,),
        ).fetchall()
        if not monitored:
            await update.message.reply_text(
                "No devices are being monitored.\n"
                "Use /alert {IP} to start monitoring one."
            )
            return
        lines = ["📊 Monitored Devices — History and Event Log\n"]
        for row in monitored:
            ip     = row["ip"]
            status = row["last_status"]
            emoji  = "✅" if status == "online" else "🔴"
            dev = conn.execute(
                "SELECT hostname, first_seen, last_seen FROM devices WHERE ip=?",
                (ip,),
            ).fetchone()
            events = conn.execute(
                "SELECT event_type, timestamp FROM events WHERE ip=?"
                " ORDER BY timestamp DESC LIMIT 5",
                (ip,),
            ).fetchall()
            lines.append(f"{emoji} {ip}")
            if dev:
                lines.append(f"  Hostname  : {dev['hostname'] or '—'}")
                lines.append(f"  First seen: {dev['first_seen']} UTC")
                lines.append(f"  Last seen : {dev['last_seen']} UTC")
            lines.append("  Recent events:")
            if events:
                for e in events:
                    lines.append(f"    • {e['event_type']} at {e['timestamp']} UTC")
            else:
                lines.append("    (none recorded yet)")
            lines.append("")
    await update.message.reply_text("\n".join(lines))


async def cmd_ping(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not _is_authorized(update):
        return
    if not context.args:
        await update.message.reply_text(
            "Usage: /ping {IP}\nExample: /ping 192.168.1.1"
        )
        return
    ip = context.args[0].strip()
    if not _valid_ip(ip):
        await update.message.reply_text("❌ Invalid IP address.")
        return
    await update.message.reply_text(f"🏓 Pinging {ip}…")
    latency = await ping_once(ip)
    if latency is None:
        await update.message.reply_text(
            f"❌ {ip} did not respond (timeout)."
        )
    else:
        await update.message.reply_text(
            f"✅ {ip} replied in {latency:.2f} ms"
        )


async def cmd_continuous(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not _is_authorized(update):
        return
    global _cont_ping_task, _cont_ping_ip
    if not context.args:
        await update.message.reply_text(
            "Usage: /continuous {IP}\nExample: /continuous 192.168.1.1"
        )
        return
    ip = context.args[0].strip()
    if not _valid_ip(ip):
        await update.message.reply_text("❌ Invalid IP address.")
        return
    if _cont_ping_task and not _cont_ping_task.done():
        await update.message.reply_text(
            f"⚠️ Continuous ping is already running for {_cont_ping_ip}\n\n"
            f"Only one IP can be monitored at a time.\n"
            f"Run /continuousStop first, then try again."
        )
        return
    _cont_ping_ip   = ip
    _cont_ping_task = asyncio.create_task(continuous_ping_loop(ip))
    await update.message.reply_text(
        f"▶️ Continuous ping to {ip} started (every {PING_CONT_INTERVAL}s)\n"
        f"View results : /log\n"
        f"Stop         : /continuousStop"
    )


async def cmd_continuous_stop(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not _is_authorized(update):
        return
    global _cont_ping_task, _cont_ping_ip
    if _cont_ping_task and not _cont_ping_task.done():
        _cont_ping_task.cancel()
        stopped_ip      = _cont_ping_ip
        _cont_ping_task = None
        _cont_ping_ip   = None
        await update.message.reply_text(
            f"⏹ Continuous ping to {stopped_ip} stopped.\n"
            f"View recorded results: /log"
        )
    else:
        await update.message.reply_text(
            "No continuous ping is currently running.\n"
            "Start one with: /continuous {IP}"
        )


async def cmd_log(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not _is_authorized(update):
        return
    target_ip = _cont_ping_ip
    if not target_ip:
        with get_db() as conn:
            row = conn.execute(
                "SELECT ip FROM ping_log ORDER BY timestamp DESC LIMIT 1"
            ).fetchone()
        if not row:
            await update.message.reply_text(
                "No ping log entries yet.\n"
                "Start one with: /continuous {IP}"
            )
            return
        target_ip = row["ip"]
    with get_db() as conn:
        rows = conn.execute(
            "SELECT ip, latency_ms, timestamp FROM ping_log"
            " WHERE ip=?"
            " ORDER BY timestamp DESC LIMIT 25",
            (target_ip,),
        ).fetchall()
    if not rows:
        await update.message.reply_text(
            f"No log entries found for {target_ip}."
        )
        return
    status = "▶️ running" if (_cont_ping_task and not _cont_ping_task.done()) else "⏹ stopped"
    lines  = [f"📈 Ping Log — {target_ip} ({status})\n"]
    for r in rows:
        lat = f"{r['latency_ms']:.2f} ms" if r["latency_ms"] is not None else "timeout"
        lines.append(f"• {lat} at {r['timestamp']} UTC")
    await update.message.reply_text("\n".join(lines))

# ── Startup ───────────────────────────────────────────────────────────────────

async def post_init(application: Application) -> None:
    asyncio.create_task(network_monitor_loop(application))


def main() -> None:
    init_db()
    app = (
        Application.builder()
        .token(BOT_TOKEN)
        .post_init(post_init)
        .build()
    )
    app.add_handler(CommandHandler("list",           cmd_list))
    app.add_handler(CommandHandler("scan",           cmd_scan))
    app.add_handler(CommandHandler("alert",          cmd_alert))
    app.add_handler(CommandHandler("info",           cmd_info))
    app.add_handler(CommandHandler("ping",           cmd_ping))
    app.add_handler(CommandHandler("continuous",     cmd_continuous))
    app.add_handler(CommandHandler("continuousStop", cmd_continuous_stop))
    app.add_handler(CommandHandler("log",            cmd_log))
    log.info("PotatoNetworkBot is live 🥔")
    app.run_polling(drop_pending_updates=True)


if __name__ == "__main__":
    main()