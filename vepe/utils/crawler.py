import base64
import os
import time
import threading

from playwright.sync_api import sync_playwright
import trafilatura
from loguru import logger
from dotenv import load_dotenv

load_dotenv()

class Crawler:
    PROXY_ENDPOINT = os.environ['PROXY_ENDPOINT']
    LOCK = threading.Lock()
    PORT2INSTANCE = dict()

    def __init__(self, port: int):
        self.port = port
        with Crawler.LOCK:
            assert (
                self.port not in Crawler.PORT2INSTANCE
            ), f"Port {self.port} already in use"
            Crawler.PORT2INSTANCE[self.port] = self
        self.ensure_ready()

    def check_ready(self):
        try:
            with sync_playwright() as p:
                browser = p.chromium.connect_over_cdp(f"http://127.0.0.1:{self.port}")
                browser.close()
            return True
        except Exception as e:
            return False

    def ensure_ready(self):
        if not self.check_ready():
            os.system(f"docker stop browserless-{self.port}")
            logger.debug(f'Proxy: {self.PROXY_ENDPOINT}')
            os.system(
                f"docker run -d --rm"
                f" --network host"
                f" -e PORT={self.port}"
                f" --name browserless-{self.port}"
                f" -e HTTP_PROXY='{self.PROXY_ENDPOINT}'"
                f" -e HTTPS_PROXY='{self.PROXY_ENDPOINT}'"
                f" browserless/chrome:latest"
            )
            
        while not self.check_ready():
            logger.info(f"Waiting for browserless at port {self.port} to be ready...")
            time.sleep(1)

    def close(self):
        with Crawler.LOCK:
            assert self.port in Crawler.PORT2INSTANCE
            assert Crawler.PORT2INSTANCE[self.port] == self
            del Crawler.PORT2INSTANCE[self.port]
    
    @classmethod
    def kill(cls, port: int):
        with cls.LOCK:
            if port in cls.PORT2INSTANCE:
                del cls.PORT2INSTANCE[port]

    def crawl(
        self, url: str, timeout: float = 180.0
    ) -> tuple[str, str | None]:  # html and markdown
        with sync_playwright() as p:
            browser = p.chromium.connect_over_cdp(f"http://127.0.0.1:{self.port}")
            page = browser.new_page()
            logger.info(f"Crawl({self.port}): {url}")
            start_time = time.time()
            page.goto(url, wait_until="networkidle", timeout=timeout * 1e3)
            html = page.content()
            browser.close()
            elapsed_time = time.time() - start_time
            logger.info(f"Crawl({self.port}): {url} took {elapsed_time:.2f} seconds")
        md = trafilatura.extract(html, output_format="markdown")
        return html, md
