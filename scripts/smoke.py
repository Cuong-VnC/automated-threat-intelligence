"""Run the dashboard from a clean temporary folder with no credentials, private data or network lookups."""

import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from urllib.request import urlopen

from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parents[1]


def test_site(base, folder):
    with sync_playwright() as pw:
        browser = pw.chromium.launch(channel="msedge", headless=True)
        page = browser.new_page(viewport={"width": 1460, "height": 1120})
        page.set_default_timeout(16000)
        external = []

        def guard(route):
            if route.request.url.startswith(base) or route.request.url in allowed:
                route.continue_()
            else:
                external.append(True)
                route.abort()

        allowed = [
            (folder / "reports/v13" / f).as_uri()
            for f in ("online150.html", "M-002.html")
        ]
        page.route("**/*", guard)

        def wait(label):
            page.get_by_text(label, exact=True).first.wait_for()
            page.wait_for_timeout(480)
            assert not page.locator('[data-testid="stException"]').count()

        def click(label):
            page.get_by_role("button", name=label, exact=True).first.click()
            page.wait_for_timeout(550)

        def snap(name):
            page.wait_for_timeout(450)
            error = page.locator('[data-testid="stException"]')
            if error.count():
                raise AssertionError(error.first.inner_text()[:240])
            if "--capture14" in sys.argv or "--capture" in sys.argv:
                page.mouse.move(5, 5)
                page.wait_for_timeout(250)
                assert "v1.4" in page.locator("body").inner_text()
                page.screenshot(path=str(ROOT / "screenshots" / f"v14-{name}.png"))

        page.goto(base)
        wait("Đối chiếu theo nguồn")
        assert "150 IOC" in page.locator("body").inner_text()
        assert "/15" in page.locator(".recall").first.inner_text()
        snap("evaluation")
        for label in ("Cục bộ + API", "Cục bộ", "Online v1.3"):
            page.get_by_text(label, exact=True).first.click()
            page.wait_for_timeout(550)
            assert ("/15" if label == "Online v1.3" else "/30") in page.locator(
                ".recall"
            ).first.inner_text()
        click("Nhập dữ liệu")
        page.get_by_text("30 IOC mẫu", exact=True).last.click()
        wait("Dữ liệu mẫu · Ngoại tuyến")
        snap("import")
        click("Bắt đầu phân tích")
        wait("30 hồ sơ · Trang 1")
        snap("queue")
        click("›")
        wait("Ghi nhận kết quả")
        click("Lịch sử")
        snap("history")
        click("Nguồn tra cứu")
        wait("Cập nhật từ GitHub")
        snap("sources")
        assert page.locator(".service14").count() == 3
        assert page.locator(".service-state.off").count() == 3
        assert not any(
            v in page.locator("body").inner_text()
            for v in ("lượt/phút", "lượt/ngày", "Tên miền, URL và liên hệ")
        )
        click("Nhập dữ liệu")
        page.get_by_text("Mẫu Project 1", exact=True).last.click()
        page.wait_for_timeout(700)
        click("Bắt đầu phân tích")
        wait("5 hồ sơ · Trang 1")
        click("›")
        wait("Ghi nhận kết quả")
        snap("alert")
        assert "Điều tra hành vi" in page.locator("body").inner_text()

        click("Phân tích IOC")
        snap("ioc")
        assert "29 báo cáo" in page.locator("body").inner_text()
        click("Xem tình huống")
        snap("study")
        assert "D120" in page.locator("body").inner_text()
        click("Mở D120")
        click("Thử ngưỡng")
        snap("performance")
        slider = page.get_by_role("slider").first
        slider.focus()
        for _ in range(5):
            slider.press("ArrowLeft")
        page.get_by_text("Mã đổi nhóm", exact=False).first.wait_for()
        page.wait_for_timeout(1000)
        snap("threshold45")
        assert (
            "D009" in page.locator("body").inner_text()
            and "D084" in page.locator("body").inner_text()
        )
        click("Phân tích hồ sơ")
        wait("Kết quả theo nguồn")
        click("Điều tra log")
        wait("Trình tự sự kiện")
        page.get_by_text("Event 4104", exact=True).first.click()
        snap("investigation")
        page.get_by_placeholder("Ghi lý do xử lý").fill("Xác minh lịch huấn luyện")
        click("Lưu đánh giá")
        wait("Đã lưu đánh giá.")
        click("Báo cáo")
        snap("report")

        def download():
            with page.expect_download() as info:
                page.get_by_text("Tải báo cáo Markdown", exact=True).last.click()
            return info.value.path().read_text(encoding="utf8")

        assert download() == (folder / "reports/v14/Dieu-tra-3-log.md").read_text(
            encoding="utf8"
        )
        page.get_by_text("Kèm kết luận đã lưu", exact=True).click()
        page.wait_for_timeout(650)
        assert "Xác minh lịch huấn luyện" in download()
        picker = page.locator('[data-testid="stMultiSelect"]').first.get_by_role(
            "combobox"
        )
        picker.focus()
        picker.press("Backspace")
        page.wait_for_timeout(850)
        pair = download()
        assert (
            "# Điều tra 2" in pair
            and "## 4104" not in pair
            and "Xác minh lịch huấn luyện" not in pair
        )
        assert not external
        print(
            "PASS v1.4 analysis, threshold 45, drilldown, case, review and Markdown",
            flush=True,
        )
        page.goto("about:blank")
        page.wait_for_timeout(600)
        page.goto(allowed[0])
        assert page.locator("#all tbody tr").count() == 150
        page.locator("#res").select_option("TP")
        assert page.locator("#all tbody tr:visible").count() == 46
        page.goto(allowed[1])
        page.locator("#q").fill("Xcitium")
        rows = page.locator("#list tr:visible")
        assert rows.count() == 1 and "@#" in rows.first.inner_text()
        assert not external
        page.close()
        browser.close()
        print(
            "PASS: offline dashboard, all evaluation tabs, 30 IOC, Project 1, report filters and Xcitium"
        )


def main():
    with tempfile.TemporaryDirectory() as tmp:
        folder = Path(tmp)
        for name in (
            "config",
            "src",
            "assets",
            "data/samples",
            "reports",
            ".streamlit",
        ):
            shutil.copytree(
                ROOT / name,
                folder / name,
                ignore=shutil.ignore_patterns("secrets.toml", "__pycache__"),
            )
        shutil.copyfile(ROOT / "app.py", folder / "app.py")
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        base = f"http://127.0.0.1:{port}/"
        env = {
            k: v
            for k, v in os.environ.items()
            if k
            not in ("VT_API_KEY", "ABUSEIPDB_KEY", "THREATFOX_KEY", "INTERNAL_DOMAINS")
        }
        proc = subprocess.Popen(
            [
                sys.executable,
                "-m",
                "streamlit",
                "run",
                "app.py",
                "--server.port",
                str(port),
                "--server.address",
                "127.0.0.1",
                "--server.headless",
                "true",
            ],
            cwd=folder,
            env=env,
            stdout=subprocess.DEVNULL,
        )
        try:
            for _ in range(60):
                if proc.poll() is not None:
                    raise RuntimeError("Server stopped")
                try:
                    with urlopen(base + "_stcore/health", timeout=1) as r:
                        if r.status == 200:
                            break
                except OSError:
                    time.sleep(0.3)
            else:
                raise TimeoutError("Streamlit")
            test_site(base, folder)
        finally:
            proc.terminate()
            proc.wait(timeout=10)


if __name__ == "__main__":
    main()
