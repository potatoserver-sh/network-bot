# 🥔 PotatoNetworkBot

A lightweight Telegram bot for home network monitoring. Runs as a Docker container on low-spec hardware (tested on a first-gen Intel i3 with 4GB RAM).

## Features

- Scan your local network and list all active devices
- Monitor specific IPs and get Telegram alerts when they go offline or come back online
- Detect new unknown devices joining your network automatically
- Single and continuous ping with latency logging
- All data stored in SQLite — no external database needed

## Commands

| Command | Description |
|---|---|
| `/list` | Show all available commands |
| `/scan` | Scan network and list all active devices |
| `/alert {IP}` | Monitor an IP — get alerted on status change |
| `/info` | Show event history for all monitored IPs |
| `/ping {IP}` | Single ping, returns latency |
| `/continuous {IP}` | Start continuous ping every 30s, stored to DB |
| `/continuousStop` | Stop the running continuous ping |
| `/log` | Show latest results from continuous ping session |

Automatic alerts fire on their own — no command needed:
- Monitored device goes offline or comes back online
- New unknown device joins your network

## Requirements

- Docker and Docker Compose
- A Telegram bot token from [@BotFather](https://t.me/BotFather)
- Your Telegram user ID from [@userinfobot](https://t.me/userinfobot)

## Setup

### 1. Clone the repo
```bash
git clone https://github.com/potatoserver-sh/potato-network-bot.git
cd potato-network-bot
```

### 2. Create your `.env` file
```bash
cp .env.example .env
nano .env
```

Fill in your values:
```env
BOT_TOKEN=your_bot_token_here
SUBNET=192.168.1.0/24
ALLOWED_USER_ID=your_numeric_user_id_here
```

### 3. Create the data directory
```bash
mkdir -p data
```

### 4. Build and run
```bash
docker compose up -d --build
```

### 5. Check logs
```bash
docker logs -f potato-network-bot
```

## Project Structure
```
potato-network-bot/
├── bot.py               # Main bot — all logic lives here
├── Dockerfile           # Container definition
├── docker-compose.yml   # Compose config
├── requirements.txt     # Python dependencies
├── .env.example         # Environment variable template
└── .gitignore
```

## Authorization

Only your Telegram account can use the bot. Set `ALLOWED_USER_ID` in `.env` to your numeric Telegram ID. Anyone else who finds the bot will get no response.

Get your ID by messaging [@userinfobot](https://t.me/userinfobot) on Telegram.

## Hardware

Built and tested on:
- Dell Inspiron laptop, Intel i3 first gen, 4GB RAM, HDD
- Ubuntu Server 24.04 headless
- Memory limit: 300MB

## License

MIT