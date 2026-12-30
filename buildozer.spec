[app]
title = DarkWP
package.name = darkwp
package.domain = org.darkwp
source.dir = .
source.include_exts = py,kv,png,jpg,jpeg,atlas,json,txt,md,html,css
source.exclude_dirs = bin,.git,__pycache__,build,.buildozer
source.exclude_patterns = v20part_*,v20_kod.txt,v21part_*,v21_kod.txt,*.bak,*.bak2,*.bak3,*.bak4,*.sqlite3,rapor_*,darkwp_log_*.log,web_last.json,fix_*.py,repair_*.py,*.zip,*.apk,empty.txt,DARKWP_ALL_CODE.txt,*.log,*.pre_v25,wpscan_*.json
version = 25.0
requirements = python3,kivy==2.3.0,requests,pymysql
orientation = portrait
fullscreen = 0
android.permissions = INTERNET
android.api = 34
android.minapi = 24
android.archs = arm64-v8a
android.accept_sdk_license = True
android.build_tools_version = 34.0.0
p4a.bootstrap = sdl2
p4a.branch = v2024.01.21

[buildozer]
log_level = 2
warn_on_root = 1
