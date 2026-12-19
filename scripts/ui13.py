"""Read-only browser tests for the seven public checks, including the older report."""

import json
from pathlib import Path

from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parents[1]
url = "http://127.0.0.1:8502/"
run = json.loads((ROOT / "local/check13.json").read_text(encoding="utf8"))
with sync_playwright() as pw:
    browser = pw.chromium.launch(channel="msedge", headless=True)
    page = browser.new_page(viewport={"width": 1460, "height": 1080})
    page.route(
        "**/*",
        lambda route: (
            route.continue_()
            if route.request.url.startswith(url)
            or route.request.url == (ROOT / "reports/v13/M-002.html").as_uri()
            else route.abort()
        ),
    )
    page.set_default_timeout(12000)
    page.goto(url)

    def wait(t):
        page.get_by_text(t, exact=True).first.wait_for()
        page.wait_for_timeout(400)

    def btn(t):
        return page.get_by_role("button", name=t, exact=True).first

    def click(t):
        btn(t).click()
        page.wait_for_timeout(550)

    def shot(name):
        page.wait_for_timeout(600)
        assert not page.locator('[data-testid="stException"]').count()
        page.screenshot(path=str(ROOT / "screenshots" / ("v13-" + name + ".png")))

    def select(prefix):
        if not page.get_by_text("Đợt " + prefix, exact=True).count():
            page.get_by_role("combobox").first.click()
            page.get_by_role("option").filter(has_text=prefix).click()
        wait("Đợt " + prefix)

    def detail(code):
        box = page.get_by_placeholder("Tìm IOC, mã hoặc quy tắc…")
        box.fill(code)
        box.press("Enter")
        wait("1 hồ sơ · Trang 1")
        wait(
            code
            + "   /   "
            + {
                "M-001": "DOMAIN",
                "M-002": "MD5",
                "M-003": "IPV4",
                "M-004": "URL",
                "M-005": "SHA256",
                "M-006": "MD5",
                "M-007": "SHA256",
            }[code]
        )
        click("›")
        wait("Ghi nhận kết quả")

    def back():
        click("Hàng đợi")
        wait("Hàng đợi điều tra")

    try:
        wait("Hàng đợi điều tra")
        select(run["id"][:6])
        wait("7 hồ sơ · Trang 1")
        shot("queue")
        detail("M-002")
        wait(run["example"]["label"])
        wait(run["example"]["type"])
        shot("file")
        count = run["example"]["detections"]
        page.get_by_text(f"Xem đủ {count} công cụ cảnh báo", exact=True).click()
        search = page.get_by_placeholder("Nhập tên để lọc…")
        search.wait_for()
        assert page.locator("table.detections").count() == 1
        full = page.locator("table.detections").last
        assert full.locator("tbody tr").count() == count
        term = full.locator("tbody tr td").first.inner_text()
        search.fill(term)
        search.press("Enter")
        page.wait_for_timeout(900)
        assert 0 < full.locator("tbody tr").count() < count
        assert term in full.inner_text()
        search.fill("")
        search.press("Enter")
        page.wait_for_timeout(800)
        assert full.locator("tbody tr").count() == count
        search.scroll_into_view_if_needed()
        page.locator("table.detections").last.scroll_into_view_if_needed()
        shot("tools")
        page.get_by_text("Thông tin tệp", exact=True).click()
        assert page.locator("pre").first.inner_text().strip()
        back()
        for num, name in [
            (3, "ip"),
            (1, "domain"),
            (4, "url"),
            (5, "sha256"),
            (6, "missing"),
            (7, "local"),
        ]:
            detail(f"M-{num:03}")
            if num == 3:
                wait("Điểm lạm dụng")
            if num == 6:
                assert not page.locator(".detections").count()
            if num == 7:
                wait("Marcoux SHA256")
            shot(name)
            back()
        select("79644f")
        detail("M-002")
        wait("Bản cũ chỉ lưu số liệu tổng hợp.")
        page.get_by_role("button").filter(has_text="Xem bản chi tiết").first.click()
        wait(run["example"]["label"])
        back()
        click("Đánh giá")
        wait("Kết quả phân loại")
        shot("evaluation")
        click("Nguồn tra cứu")
        wait("Cập nhật từ GitHub")
        shot("sources")
        page.goto((ROOT / "reports/v13/M-002.html").as_uri())
        assert page.locator("#list tr").count() == count
        page.locator("#q").fill(term)
        assert 0 < page.locator("#list tr:visible").count() < count
        print(
            "UI passed: 7 indicators, source cards, flag counts, filtering, file hashes, history, metrics."
        )
    except BaseException:
        page.screenshot(path=str(ROOT / "local/ui13-debug.png"))
        raise
    finally:
        browser.close()
