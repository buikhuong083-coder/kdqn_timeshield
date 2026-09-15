# -*- coding: utf-8 -*-
"""Default blocklists: game apps (process/firewall) + web games (domain).

Users can add/remove entries via the GUI; these lists are the starting point
loaded at install time. Process names are lowercase for case-insensitive matching.
"""

# Popular game app process names (without .exe extension)
DEFAULT_BLOCKED_PROCESSES = [
    "robloxplayer",
    "robloxstudio",
    "robloxcrasher",
    "robloxplayerbeta",
    "robloxstudiobeta",
    "minecraft",
    "minecraft.windows",       # Minecraft Bedrock
    "minecraftlauncher",       # Minecraft Java
    "javaw",                   # Java launcher (old Minecraft / Java games)
    "steam",
    "steamwebhelper",
    "steamerrorreporter",
    "epicgameslauncher",
    "epicwebhelper",
    "unrealcefsubprocess",
    "valorant",
    "valorant-win64-shipping",
    "vgtray",                  # VALORANT Vanguard tray
    "vgc",                     # VALORANT Vanguard anti-cheat
    "leagueclient",
    "leagueclientux",
    "riotclient",
    "riotclientservices",
    "riotclientcrashhandler",
    "genshinimpact",
    "hoyoplay",
    "ysgame",                  # Genshin process name
    "honkaiimpact3rd",
    "starrail",                # Honkai: Star Rail
    "gta5",
    "playgtav",
    "gtavlauncher",
    "dota2",
    "csgo",
    "cs2",
    "fortnite",
    "fortniteclient-win64-shipping",
    "r5apex",                  # Apex Legends
    "wegame",
    "battle.net",
    "agent",                   # Battle.net agent (normalized from agent.exe)
    "origin",
    "uplay",
    "rockstargamesservice",
    "eadesktop",               # EA app desktop
    "eabackgroundservice",     # EA background service
    "spotify",
    "tiktok",
    "douyin",
    # --- Vietnam-specific games & platforms ---
    "freefire",                # Garena Free Fire
    "ffeservice",              # Free Fire emulator service
    "aov",                     # Arena of Valor / Lien Quan Mobile
    "arenaofvalor",
    "fconline",                # FC Online
    "fifapconline",
    "playtogether",            # Play Together (VNG)
    "ptgame",
    "garena",                  # Garena launcher
    "garenaclient",
    "garenavc",
    "zingplay",                # ZingPlay (VNG)
]

# Popular web game domains (blocked via HOSTS file: 0.0.0.0 domain)
DEFAULT_WEB_BLOCKLIST = [
    # --- International ---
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
    "scratch.mit.edu",         # Scratch — remove if child is learning to code
    "gdevelop.io",
    "skribbl.io",
    "amongus.io",
    "fnafworld.com",
    # --- Vietnam browser game portals ---
    "gamevui.vn",
    "www.gamevui.vn",
    "chingame.vn",
    "game24h.vn",
    "congame.vn",
    "bigame.vn",
    "gamemini.vn",
    "vui123.vn",
    "yeucung.net",
    "gamenghien.vn",
    "choigame.vn",
    # --- Vietnam game platforms ---
    "garena.vn",
    "zing.vn",
    "zingplay.vn",
    "hplus.com.vn",
    "appota.com",
    "gplay.vn",
]

DEFAULT_GAME_EXE_PATHS = [
    r"C:\Program Files (x86)\Steam\steam.exe",
    r"C:\Program Files\Steam\steam.exe",
    r"C:\Program Files\Epic Games\Launcher\Portal\Binaries\Win64\EpicGamesLauncher.exe",
    r"C:\Riot Games\Riot Client\RiotClientServices.exe",
    r"C:\Garena\Games\Garena\garena.exe",
]

# Discord separated out (NOT in main blocklist) — "update" is too broad
BLOCKED_DISCORD = {
    "processes": ["discord"],
    "web": ["discord.com", "discord.gg", "discordapp.com"],
}


def get_effective_blocklists(cfg):
    """Return (processes: list, web: list) — the effective blocklists.

    If cfg.get("discord_blocked", True) = True → merge BLOCKED_DISCORD in.
    If False → filter "discord" out of blocklist (for machines that already have
    "discord" in their signed config blocklist).

    Both branches dedupe the resulting lists to keep entries unique even when
    the input has duplicates (e.g. user added "discord" while it was already
    merged in by default).
    """
    processes = list(cfg.get("blocklist", []))
    web = list(cfg.get("web_blocklist", []))

    discord_blocked = cfg.get("discord_blocked", True)

    if discord_blocked:
        # Merge Discord into lists (avoid duplicates)
        for p in BLOCKED_DISCORD["processes"]:
            if p not in processes:
                processes.append(p)
        for w in BLOCKED_DISCORD["web"]:
            if w not in web:
                web.append(w)
    else:
        # Filter "discord" out of lists (machines with "discord" in their
        # signed config need it filtered when discord_blocked=False)
        processes = [p for p in processes
                     if p not in BLOCKED_DISCORD["processes"]]
        web = [w for w in web if w not in BLOCKED_DISCORD["web"]]

    # Dedupe while preserving order
    processes = _dedupe_keep_order(processes)
    web = _dedupe_keep_order(web)

    return processes, web


def _dedupe_keep_order(items):
    """Return the list with duplicates removed, preserving first-seen order."""
    seen = set()
    out = []
    for x in items:
        if x not in seen:
            seen.add(x)
            out.append(x)
    return out
