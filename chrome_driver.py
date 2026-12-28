#
#  GoogleFindMyTools - A set of tools to interact with the Google Find My API
#  Copyright © 2024 Leon Böttger. All rights reserved.
#
import os
import platform
import re
import shutil
import subprocess
import time

import undetected_chromedriver as uc


class _SafeChrome(uc.Chrome):
    """Suppress benign Windows handle-invalid errors (OSError: [WinError 6]) on exit (PR #113)."""

    def quit(self):
        try:
            super().quit()
        except OSError:
            pass

    def __del__(self):
        try:
            super().__del__()
        except (OSError, AttributeError, TypeError):
            pass


def should_keep_chrome() -> bool:
    """Return True when GFMT_KEEP_CHROME opts out of killing running Chrome instances."""
    val = os.environ.get("GFMT_KEEP_CHROME", "").strip().lower()
    return val in ("1", "true", "yes", "on")


def detect_chrome_major_version(chrome_path=None):
    """Detect the installed Chrome major version dynamically (avoid hardcoded version_main)."""
    env_ver = os.environ.get("GFMT_CHROME_VERSION_MAIN")
    if env_ver and env_ver.isdigit():
        return int(env_ver)

    if platform.system() == "Windows":
        try:
            import winreg
            for hive in (winreg.HKEY_CURRENT_USER, winreg.HKEY_LOCAL_MACHINE):
                for subkey in (
                    r"Software\Google\Chrome\BLBeacon",
                    r"Software\WOW6432Node\Google\Chrome\BLBeacon",
                ):
                    try:
                        with winreg.OpenKey(hive, subkey) as k:
                            val, _ = winreg.QueryValueEx(k, "version")
                            m = re.match(r"^(\d+)\.", str(val).strip())
                            if m:
                                return int(m.group(1))
                    except OSError:
                        pass
        except Exception:
            pass

    exe = chrome_path or find_chrome()
    if exe and platform.system() != "Windows":
        try:
            out = subprocess.check_output([exe, "--version"], text=True, timeout=5)
            m = re.search(r"(\d+)\.\d+\.\d+\.\d+", out)
            if m:
                return int(m.group(1))
        except Exception:
            pass

    return None


def find_chrome():
    """Find Chrome executable using known paths and system commands."""
    possible_paths = [
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
        r"C:\ProgramData\chocolatey\bin\chrome.exe",
        r"C:\Users\%USERNAME%\AppData\Local\Google\Chrome\Application\chrome.exe",
        "/usr/bin/google-chrome",
        "/usr/local/bin/google-chrome",
        "/opt/google/chrome/chrome",
        "/snap/bin/chromium",
        "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    ]
    # Check predefined paths
    for path in possible_paths:
        expanded = os.path.expandvars(path)
        if os.path.exists(expanded):
            return expanded
    # Use system command to find Chrome
    try:
        if platform.system() == "Windows":
            chrome_path = shutil.which("chrome")
        else:
            chrome_path = shutil.which("google-chrome") or shutil.which("chromium")
        if chrome_path:
            return chrome_path
    except Exception as e:
        print(f"[ChromeDriver] Error while searching system paths: {e}")
    return None


def get_options():
    chrome_options = uc.ChromeOptions()
    chrome_options.add_argument("--start-maximized")
    chrome_options.add_argument("--no-sandbox")
    chrome_options.add_argument("--disable-dev-shm-usage")
    return chrome_options


def create_driver():
    """Create a Chrome WebDriver with undetected_chromedriver."""
    chrome_path = find_chrome()
    version_main = detect_chrome_major_version(chrome_path)
    uc_kwargs = {"version_main": version_main} if version_main else {}
    print(f"[ChromeDriver] Detected Chrome major version: {version_main or 'auto'}")

    try:
        if should_keep_chrome():
            print("[ChromeDriver] GFMT_KEEP_CHROME=1 set; keeping existing Chrome windows open.")
        else:
            try:
                if platform.system() == "Windows":
                    os.system("taskkill /f /im chrome.exe >nul 2>&1")
                else:
                    os.system("pkill -f chrome")
                time.sleep(2)  # Wait for processes to close
            except Exception:
                pass

        chrome_options = get_options()
        driver = _SafeChrome(options=chrome_options, **uc_kwargs)
        print("[ChromeDriver] Installed and browser started.")
        return driver
    except Exception as e:
        print(f"[ChromeDriver] Default ChromeDriver creation failed: {e}")
        print("[ChromeDriver] Trying alternative paths...")
        if chrome_path:
            chrome_options = get_options()
            chrome_options.binary_location = chrome_path
            try:
                driver = _SafeChrome(options=chrome_options, **uc_kwargs)
                print(f"[ChromeDriver] ChromeDriver started using {chrome_path}")
                return driver
            except Exception as e:
                print(f"[ChromeDriver] ChromeDriver failed using path {chrome_path}: {e}")
        else:
            print("[ChromeDriver] No Chrome executable found in known paths.")

        # Final fallback - try auto-detection without version_main
        if uc_kwargs:
            print("[ChromeDriver] Trying auto-detected ChromeDriver version...")
            try:
                chrome_options = get_options()
                driver = _SafeChrome(options=chrome_options)
                print("[ChromeDriver] Started with auto-detected version successfully.")
                return driver
            except Exception as e:
                print(f"[ChromeDriver] Auto-detect fallback also failed: {e}")

        raise Exception(
            "[ChromeDriver] Failed to install ChromeDriver. A current version of Chrome was not detected on your system.\n"
            "If you know that Chrome is installed, update Chrome to the latest version. If the script is still not working, "
            "set GFMT_CHROME_VERSION_MAIN or the path to your Chrome executable manually."
        )


if __name__ == '__main__':
    create_driver()
