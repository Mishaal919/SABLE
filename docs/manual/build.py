"""Build docs/SABLE_User_Manual.pdf from manual.html.

Needs Playwright, which SABLE itself does not use:

    pip install playwright
    playwright install chromium

Set BROWSER_EXECUTABLE to use an existing Chrome or Chromium (version 131 or newer)
instead of the downloaded one. Run: python docs/manual/build.py
"""
import os
from pathlib import Path

from playwright.sync_api import sync_playwright

HERE = Path(__file__).resolve().parent
OUTPUT = HERE.parent / 'SABLE_User_Manual.pdf'


def main():
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(executable_path=os.environ.get('BROWSER_EXECUTABLE'))
        page = browser.new_page()
        page.goto((HERE / 'manual.html').as_uri(), wait_until='load')
        page.pdf(path=str(OUTPUT), prefer_css_page_size=True, print_background=True,
                 outline=True, tagged=True)
        browser.close()
    print(f'Wrote {OUTPUT}')


if __name__ == '__main__':
    main()
