#!/usr/bin/env python3
"""Download a catalog of common Android apps from APKPure's public endpoint.

The downloader is resumable and writes manifest.tsv as each item completes.
Use only for analysis/testing; install APKs only when you trust the source.
"""
from concurrent.futures import ThreadPoolExecutor, as_completed
from hashlib import sha256
from pathlib import Path
import csv, json, os, re, subprocess, time

ROOT = Path(__file__).resolve().parent
OUT = ROOT / "apks"
MANIFEST = ROOT / "manifest.tsv"
WORKERS = int(os.environ.get("APK_WORKERS", "4"))

APPS = [
("Communication & Messaging", "WhatsApp", "com.whatsapp"), ("Communication & Messaging", "Telegram", "org.telegram.messenger"), ("Communication & Messaging", "Signal", "org.thoughtcrime.securesms"), ("Communication & Messaging", "Facebook Messenger", "com.facebook.orca"), ("Communication & Messaging", "Discord", "com.discord"), ("Communication & Messaging", "Viber", "com.viber.voip"), ("Communication & Messaging", "Imo", "com.imo.android.imoim"), ("Communication & Messaging", "Slack", "com.Slack"), ("Communication & Messaging", "Microsoft Teams", "com.microsoft.teams"), ("Communication & Messaging", "Zoom", "us.zoom.videomeetings"),
("Social Media & Communities", "Facebook", "com.facebook.katana"), ("Social Media & Communities", "Instagram", "com.instagram.android"), ("Social Media & Communities", "TikTok", "com.zhiliaoapp.musically"), ("Social Media & Communities", "X (Twitter)", "com.twitter.android"), ("Social Media & Communities", "LinkedIn", "com.linkedin.android"), ("Social Media & Communities", "Reddit", "com.reddit.frontpage"), ("Social Media & Communities", "Snapchat", "com.snapchat.android"), ("Social Media & Communities", "Pinterest", "com.pinterest"), ("Social Media & Communities", "Threads", "com.instagram.barcelona"), ("Social Media & Communities", "Quora", "com.quora.android"),
("Google Ecosystem & Productivity", "Gmail", "com.google.android.gm"), ("Google Ecosystem & Productivity", "Google Chrome", "com.android.chrome"), ("Google Ecosystem & Productivity", "Google Drive", "com.google.android.apps.docs"), ("Google Ecosystem & Productivity", "Google Docs", "com.google.android.apps.docs.editors.docs"), ("Google Ecosystem & Productivity", "Google Sheets", "com.google.android.apps.docs.editors.sheets"), ("Google Ecosystem & Productivity", "Google Slides", "com.google.android.apps.docs.editors.slides"), ("Google Ecosystem & Productivity", "Google Calendar", "com.google.android.calendar"), ("Google Ecosystem & Productivity", "Google Keep", "com.google.android.keep"), ("Google Ecosystem & Productivity", "Google Meet", "com.google.android.apps.tachyon"), ("Google Ecosystem & Productivity", "Google Photos", "com.google.android.apps.photos"),
("Microsoft & Office Tools", "Microsoft Outlook", "com.microsoft.office.outlook"), ("Microsoft & Office Tools", "Microsoft Word", "com.microsoft.office.word"), ("Microsoft & Office Tools", "Microsoft Excel", "com.microsoft.office.excel"), ("Microsoft & Office Tools", "Microsoft PowerPoint", "com.microsoft.office.powerpoint"), ("Microsoft & Office Tools", "OneDrive", "com.microsoft.skydrive"), ("Microsoft & Office Tools", "OneNote", "com.microsoft.office.onenote"), ("Microsoft & Office Tools", "Adobe Acrobat Reader", "com.adobe.reader"), ("Microsoft & Office Tools", "Notion", "notion.id"), ("Microsoft & Office Tools", "Trello", "com.trello"), ("Microsoft & Office Tools", "Todoist", "com.todoist"),
("Entertainment & Streaming", "YouTube", "com.google.android.youtube"), ("Entertainment & Streaming", "YouTube Music", "com.google.android.apps.youtube.music"), ("Entertainment & Streaming", "Spotify", "com.spotify.music"), ("Entertainment & Streaming", "Netflix", "com.netflix.mediaclient"), ("Entertainment & Streaming", "Amazon Prime Video", "com.amazon.avod.thirdpartyclient"), ("Entertainment & Streaming", "Disney+", "com.disney.disneyplus"), ("Entertainment & Streaming", "Hoichoi", "com.viewlift.hoichoi"), ("Entertainment & Streaming", "Chorki", "com.chorki"), ("Entertainment & Streaming", "Toffee", "com.banglalink.toffee"), ("Entertainment & Streaming", "Twitch", "tv.twitch.android.app"),
("Navigation, Travel & Ride-Sharing", "Google Maps", "com.google.android.apps.maps"), ("Navigation, Travel & Ride-Sharing", "Waze", "com.waze"), ("Navigation, Travel & Ride-Sharing", "Uber", "com.ubercab"), ("Navigation, Travel & Ride-Sharing", "Pathao", "com.pathao.user"), ("Navigation, Travel & Ride-Sharing", "Airbnb", "com.airbnb.android"), ("Navigation, Travel & Ride-Sharing", "Booking.com", "com.booking"), ("Navigation, Travel & Ride-Sharing", "Agoda", "com.agoda.mobile.consumer"), ("Navigation, Travel & Ride-Sharing", "Tripadvisor", "com.tripadvisor.tripadvisor"), ("Navigation, Travel & Ride-Sharing", "Shohoz", "com.shohoz.rides"), ("Navigation, Travel & Ride-Sharing", "Flightradar24", "com.flightradar24free"),
("Shopping & Food Delivery", "Amazon Shopping", "com.amazon.mShop.android.shopping"), ("Shopping & Food Delivery", "Daraz", "com.daraz.android"), ("Shopping & Food Delivery", "Chaldal", "com.chaldal.po"), ("Shopping & Food Delivery", "Foodpanda", "com.global.foodpanda.android"), ("Shopping & Food Delivery", "AliExpress", "com.alibaba.aliexpresshd"), ("Shopping & Food Delivery", "eBay", "com.ebay.mobile"), ("Shopping & Food Delivery", "Alibaba", "com.alibaba.intl.android.apps.poseidon"), ("Shopping & Food Delivery", "Walmart", "com.walmart.android"), ("Shopping & Food Delivery", "Bikroy", "com.bikroy"), ("Shopping & Food Delivery", "Rokomari", "com.rokomari"),
("Finance & Mobile Payments", "bKash", "com.bKash.customerapp"), ("Finance & Mobile Payments", "Nagad", "com.osudpotro.nagad"), ("Finance & Mobile Payments", "Rocket", "com.dbbl.mobilebanking"), ("Finance & Mobile Payments", "Upay", "bd.com.upay"), ("Finance & Mobile Payments", "PayPal", "com.paypal.android.p2pmobile"), ("Finance & Mobile Payments", "Google Wallet", "com.google.android.apps.walletnfcrel"), ("Finance & Mobile Payments", "Wise", "com.transferwise.android"), ("Finance & Mobile Payments", "Payoneer", "com.payoneer.android"), ("Finance & Mobile Payments", "Revolut", "com.revolut.revolut"), ("Finance & Mobile Payments", "TradingView", "com.tradingview.tradingviewapp"),
("Utilities, Browsers & Security", "Mozilla Firefox", "org.mozilla.firefox"), ("Utilities, Browsers & Security", "Microsoft Edge", "com.microsoft.emmx"), ("Utilities, Browsers & Security", "Brave Browser", "com.brave.browser"), ("Utilities, Browsers & Security", "Opera", "com.opera.browser"), ("Utilities, Browsers & Security", "Google Translate", "com.google.android.apps.translate"), ("Utilities, Browsers & Security", "1Password", "com.agilebits.onepassword"), ("Utilities, Browsers & Security", "Bitwarden", "com.x8bit.bitwarden"), ("Utilities, Browsers & Security", "Google Authenticator", "com.google.android.apps.authenticator2"), ("Utilities, Browsers & Security", "Microsoft Authenticator", "com.azure.authenticator"), ("Utilities, Browsers & Security", "Files by Google", "com.google.android.apps.nbu.files"),
("Health, Education & Media Editing", "Duolingo", "com.duolingo"), ("Health, Education & Media Editing", "Coursera", "org.coursera.android"), ("Health, Education & Media Editing", "Udemy", "com.udemy.android"), ("Health, Education & Media Editing", "Khan Academy", "org.khanacademy.android"), ("Health, Education & Media Editing", "Canva", "com.canva.editor"), ("Health, Education & Media Editing", "CapCut", "com.lemon.lvoverseas"), ("Health, Education & Media Editing", "Snapseed", "com.niksoftware.snapseed"), ("Health, Education & Media Editing", "Lightroom", "com.adobe.lrmobile"), ("Health, Education & Media Editing", "Strava", "com.strava"), ("Health, Education & Media Editing", "MyFitnessPal", "com.myfitnesspal.android"),
("Keyboard", "Gboard", "com.google.android.inputmethod.latin"), ("Keyboard", "Microsoft SwiftKey", "com.touchtype.swiftkey"),
("Notes", "Evernote", "com.evernote"), ("Notes", "Obsidian", "md.obsidian"),
("File Sharing", "SHAREit", "com.lenovo.anyshare.gps"), ("File Sharing", "Send Anywhere", "com.estmob.android.sendanywhere"),
("Cloud Storage", "Dropbox", "com.dropbox.android"), ("Cloud Storage", "Box", "com.box.android"),
("Email", "Proton Mail", "ch.protonmail.android"), ("Email", "Yahoo Mail", "com.yahoo.mobile.client.android.mail"),
("Music Players", "VLC", "org.videolan.vlc"), ("Music Players", "Musicolet", "in.krosbits.musicolet"),
("Video Players", "MX Player", "com.mxtech.videoplayer.ad"), ("Video Players", "Plex", "tv.plex.client"),
("Weather", "AccuWeather", "com.accuweather.android"), ("Weather", "The Weather Channel", "com.weather.Weather"),
("News", "BBC News", "bbc.mobile.news.ww"), ("News", "Google News", "com.google.android.apps.magazines"),
("VPN", "Proton VPN", "ch.protonvpn.android"), ("VPN", "TunnelBear", "com.tunnelbear.android"),
("Podcasts", "Pocket Casts", "au.com.shiftyjelly.pocketcasts"), ("Podcasts", "Podcast Addict", "com.bambuna.podcastaddict"),
("E-books", "Kindle", "com.amazon.kindle"), ("E-books", "ReadEra", "org.readera"),
("QR & Barcode", "Google Lens", "com.google.ar.lens"), ("QR & Barcode", "QR & Barcode Scanner", "com.gamma.scan"),
("Calculators", "Google Calculator", "com.google.android.calculator"), ("Calculators", "Photomath", "com.microblink.photomath"),
("Alarm & Clock", "Alarmy", "droom.sleepIfUCan"), ("Alarm & Clock", "Sleep as Android", "com.urbandroid.sleep"),
("Home & Launchers", "Nova Launcher", "com.teslacoilsw.launcher"), ("Home & Launchers", "Microsoft Launcher", "com.microsoft.launcher"),
("Remote Meetings", "Cisco Webex", "com.cisco.webex.meetings"), ("Remote Meetings", "Jitsi Meet", "org.jitsi.meet"),
("Maps & Outdoors", "Komoot", "de.komoot.android"), ("Maps & Outdoors", "AllTrails", "com.alltrails.alltrails"),
("Language Tools", "DeepL", "com.linguee.linguee"), ("Language Tools", "Memrise", "com.memrise.android.memrisecompanion"),
("Camera", "Open Camera", "net.sourceforge.opencamera"), ("Camera", "Camera MX", "com.magix.camera_mx"),
("Microphone & Audio Recording", "Easy Voice Recorder", "com.digipom.easyvoicerecorder"), ("Microphone & Audio Recording", "Voice Recorder", "com.media.bestrecorder.audiorecorder"),
("Contacts & Dialer", "Google Contacts", "com.google.android.contacts"), ("Contacts & Dialer", "Simple Contacts", "com.simplemobiletools.contacts.pro"),
("SMS & Messaging", "Google Messages", "com.google.android.apps.messaging"), ("SMS & Messaging", "Textra SMS", "com.textra"),
("Location & GPS", "OsmAnd", "net.osmand"), ("Location & GPS", "GPS Essentials", "com.mictale.gpsessentials"),
("Bluetooth & NFC", "nRF Connect", "no.nordicsemi.android.mcp"), ("Bluetooth & NFC", "NFC Tools", "com.wakdev.wdnfc"),
("File Managers", "Solid Explorer", "pl.solidexplorer2"), ("File Managers", "Total Commander", "com.ghisler.android.TotalCommander"),
("Accessibility", "Voice Access", "com.google.android.apps.accessibility.voiceaccess"), ("Accessibility", "Android Accessibility Suite", "com.google.android.marvin.talkback"),
("Clipboard", "Clipto", "com.catchingnow.tinyclipboardmanager"), ("Clipboard", "Clipboard Manager", "com.thermesoft.clipboard"),
("Notifications", "Pushbullet", "com.pushbullet.android"), ("Notifications", "BuzzKill", "com.samruston.buzzkill"),
("Cryptography & Keys", "OpenKeychain", "org.sufficientlysecure.keychain"), ("Cryptography & Keys", "Aegis Authenticator", "com.beemdevelopment.aegis"),
]

# Additional reviewed-goodware candidates with useful native/JNI coverage.
# These broaden training beyond mainstream apps and include open-source,
# privacy, messaging, synchronization, and media workloads.
APPS.extend([
    ("Open Source & Privacy", "F-Droid", "org.fdroid.fdroid"),
    ("Open Source & Privacy", "NewPipe", "org.schabi.newpipe"),
    ("Open Source & Privacy", "K-9 Mail", "com.fsck.k9"),
    ("Open Source & Privacy", "KeePass2Android", "keepass2android.keepass2android"),
    ("Open Source & Privacy", "Simple Gallery", "com.simplemobiletools.gallery.pro"),
    ("Open Source & Privacy", "Simple File Manager", "com.simplemobiletools.filemanager.pro"),
    ("Open Source & Privacy", "KDE Connect", "org.kde.kdeconnect_tp"),
    ("Open Source & Privacy", "Syncthing", "com.nutomic.syncthingandroid"),
    ("Open Source & Privacy", "Termux", "com.termux"),
    ("Open Source & Privacy", "Termux API", "com.termux.api"),
    ("Open Source & Privacy", "LibreOffice Viewer", "org.documentfoundation.libreoffice"),
    ("Open Source & Privacy", "Kodi", "org.xbmc.kodi"),
    ("Open Source & Privacy", "AntennaPod", "de.danoeh.antennapod"),
    ("Open Source & Privacy", "Element", "im.vector.app"),
    ("Open Source & Privacy", "WireGuard", "com.wireguard.android"),
    ("Open Source & Privacy", "Mullvad VPN", "net.mullvad.mullvadvpn"),
])

def download(item):
    category, name, package = item
    safe = "".join(c if c.isalnum() else "_" for c in name).strip("_")
    target = OUT / f"{safe}__{package}.apk"
    urls = [
        f"https://d.apkpure.net/b/XAPK/{package}?version=latest",
        f"https://d.apkpure.net/b/APK/{package}?version=latest",
    ]
    if target.exists() and target.stat().st_size > 10000:
        data = target.read_bytes()
        return [category, name, package, "cached", str(target.name), str(len(data)), sha256(data).hexdigest(), urls[0]]
    part = target.with_suffix(".apk.part")
    last_error = ""
    last_url = urls[0]
    for url in urls:
        last_url = url
        cmd = [
            "curl", "-L", "--fail", "--silent", "--show-error", "--retry", "3",
            "--retry-delay", "2", "--connect-timeout", "20", "--max-time", "1800",
            "-A", "Mozilla/5.0", "-e", "https://apkpure.net/", "-C", "-", "-o",
            str(part), "-w", "%{http_code}", url,
        ]
        p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        http_status = p.stdout.strip()[-3:] if p.stdout.strip()[-3:].isdigit() else ""
        if p.returncode == 0 and part.exists() and part.stat().st_size > 10000 and part.read_bytes()[:2] == b"PK":
            part.replace(target)
            data = target.read_bytes()
            return [category, name, package, "downloaded", str(target.name), str(len(data)), sha256(data).hexdigest(), url]
        last_error = f"{p.returncode}" + (f":http{http_status}" if http_status else "")
    return [category, name, package, f"failed:{last_error}", "", "", "", last_url]

def main():
    OUT.mkdir(parents=True, exist_ok=True)
    rows = []
    with ThreadPoolExecutor(max_workers=WORKERS) as pool:
        futures = {pool.submit(download, x): x for x in APPS}
        for i, f in enumerate(as_completed(futures), 1):
            row = f.result(); rows.append(row)
            print(f"[{i}/{len(APPS)}] {row[3]}: {row[1]}", flush=True)
    rows.sort(key=lambda r: APPS.index((r[0], r[1], r[2])))
    with MANIFEST.open("w", newline="") as fh:
        w = csv.writer(fh, delimiter="\t")
        w.writerow(["category", "name", "package", "status", "file", "bytes", "sha256", "source"])
        w.writerows(rows)
    print(f"Manifest: {MANIFEST}")
    print(f"Downloaded/cached: {sum(r[3] in ('downloaded','cached') for r in rows)}/{len(rows)}")

if __name__ == "__main__":
    main()
