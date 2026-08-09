# -*- coding: utf-8 -*-
"""Danh sách đen mặc định: app game (process/firewall) + web game (domain).

Người dùng có thể thêm/bớt qua GUI; các danh sách này chỉ là điểm khởi đầu
được nạp lúc cài đặt. Tên tiến trình để ở dạng chữ thường để so khớp không
phân biệt hoa thường.
"""

# Tên tiến trình app game phổ biến (bỏ đuôi .exe)
DEFAULT_BLOCKED_PROCESSES = [
    "robloxplayer",
    "robloxstudio",
    "robloxcrasher",
    "minecraft",
    "javaw",                 # Java launcher (Minecraft cũ / game Java)
    "steam",
    "steamwebhelper",
    "epicgameslauncher",
    "valorant",
    "leagueclient",
    "leagueclientux",
    "riotclient",
    "riotclientservices",
    "genshinimpact",
    "ysgame",                # Genshin process name
    "honkaiimpact3rd",
    "starrail",              # Honkai: Star Rail
    "gta5",
    "playgtav",
    "dota2",
    "csgo",
    "cs2",
    "fortnite",
    "wegame",
    "battle.net",
    "agent.exe",             # Battle.net agent
    "origin",
    "uplay",
    "rockstargamesservice",
    "discord",
    "spotify",
    "tiktok",
    "douyin",
]

# Domain web game phổ biến (chặn qua file HOSTS: 0.0.0.0 domain)
DEFAULT_WEB_BLOCKLIST = [
    "roblox.com",
    "www.roblox.com",
    "web.roblox.com",
    "api.roblox.com",
    "y8.com",
    "poki.com",
    "crazygames.com",
    "friv.com",
    "miniclip.com",
    "coolmathgames.com",
    "kongregate.com",
    "agame.com",
    "kizi.com",
    "girlsgogames.com",
    "io.html5games.com",
    "gamesnacks.com",
    "addictinggames.com",
    "nitrome.com",
    "twoplayergames.org",
    "kiz10.com",
    "subway-surfers.com",
    "temple-runnergame.com",
    "nick.com",
    "cartoonnetworkhq.com",
    "gameforge.com",
    "mojang.com",
    "battlefield.com",
    "turbowarp.org",
    "scratch.mit.edu",       # Scratch — gỡ ra nếu con đang học lập trình
    "gdevelop.io",
    "skribbl.io",
    "amongus.io",
    "fnafworld.com",
]

DEFAULT_GAME_EXE_PATHS = [
    r"C:\Program Files (x86)\Steam\steam.exe",
    r"C:\Program Files\Steam\steam.exe",
    r"C:\Program Files\Epic Games\Launcher\Portal\Binaries\Win64\EpicGamesLauncher.exe",
    r"C:\Riot Games\Riot Client\RiotClientServices.exe",
]
