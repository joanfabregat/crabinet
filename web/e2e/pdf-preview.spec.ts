import { expect, test } from "@playwright/test";

import { openSignedIn } from "./helpers";

test("a PDF previews its pages with pdf.js under the application CSP", async ({
  page,
}) => {
  const cspViolations: string[] = [];
  const pageErrors: string[] = [];
  page.on("console", (message) => {
    const text = message.text();
    if (/content security policy|refused to/i.test(text)) {
      cspViolations.push(text);
    }
  });
  page.on("pageerror", (error) => pageErrors.push(error.message));
  const openRequests: { status: number; range: string | null }[] = [];
  page.on("response", (response) => {
    if (new URL(response.url()).pathname.endsWith("/open")) {
      openRequests.push({
        status: response.status(),
        range: response.request().headers()["range"] ?? null,
      });
    }
  });
  // Recorded in the page itself as well, so violations reported only as
  // events (from the worker or a blocked fetch) are caught too.
  await page.addInitScript(() => {
    const seen: string[] = [];
    (window as unknown as { __cspViolations: string[] }).__cspViolations = seen;
    document.addEventListener("securitypolicyviolation", (event) => {
      seen.push(`${event.effectiveDirective} ${event.blockedURI}`);
    });
  });

  await openSignedIn(page);
  await page.getByRole("link", { name: "text.pdf", exact: true }).click();
  await expect(
    page.getByRole("heading", { name: "text.pdf", level: 2 }),
  ).toBeFocused();

  const firstPage = page.getByRole("img", { name: "Page 1 of text.pdf" });
  await expect(firstPage).toBeVisible();
  await expect(
    page.getByRole("status", { name: "Loading preview" }),
  ).toHaveCount(0);
  await expect(
    page.getByRole("link", { name: "Open text.pdf in a new tab", exact: true }),
  ).toHaveAttribute("href", "/api/v1/shares/read-only/open?path=text.pdf");
  await expect(
    page
      .getByRole("complementary", { name: "text.pdf" })
      .getByRole("link", { name: "Download text.pdf", exact: true }),
  ).toBeVisible();

  // Page 1 of the fixture has a red band across its top; page 2 is a blue
  // square. The canvas must hold page 1's pixels, not a blank page.
  const pixel = await firstPage.evaluate((element) => {
    const canvas = element as HTMLCanvasElement;
    const context = canvas.getContext("2d");
    if (!context) throw new Error("canvas has no 2d context");
    const x = Math.floor(canvas.width / 2);
    const y = Math.floor(canvas.height * (132 / 792));
    return Array.from(context.getImageData(x, y, 1, 1).data);
  });
  expect(pixel[0]).toBeGreaterThan(150);
  expect(pixel[1]).toBeLessThan(80);
  expect(pixel[2]).toBeLessThan(80);

  // pdf.js fetched the inline route itself; every response was a success.
  expect(openRequests.length).toBeGreaterThan(0);
  for (const request of openRequests) {
    expect([200, 206]).toContain(request.status);
  }

  expect(cspViolations).toEqual([]);
  expect(
    await page.evaluate(
      () =>
        (window as unknown as { __cspViolations: string[] }).__cspViolations,
    ),
  ).toEqual([]);
  expect(pageErrors).toEqual([]);
});

test("a long PDF shows its first page in the side panel and every page when expanded", async ({
  page,
}) => {
  // Each page of the fixture has a band 72–192 pt from its top, cycling red,
  // green, blue, and orange, and "Page n" below it. Page 7 is landscape.
  // By label, not role: an undrawn page's canvas is hidden.
  const bandColour = (number: number) =>
    page
      .locator(`canvas[aria-label="Page ${number} of pages.pdf"]`)
      .evaluate((element) => {
        const canvas = element as HTMLCanvasElement;
        const context = canvas.getContext("2d");
        if (!context || canvas.width === 0) return null;
        const x = Math.floor(canvas.width / 2);
        const y = Math.floor(canvas.height * (132 / 792));
        return Array.from(context.getImageData(x, y, 1, 1).data.slice(0, 3));
      });
  // Colour conversion may round a channel either way.
  const rgb = (...channels: number[]) =>
    channels.map((channel) => expect.closeTo(channel, -1));
  const pageErrors: string[] = [];
  page.on("pageerror", (error) => pageErrors.push(error.message));

  await openSignedIn(page);
  await page.getByRole("link", { name: "pages.pdf", exact: true }).click();
  const list = page.getByRole("list", { name: "Pages of pages.pdf" });
  const items = list.getByRole("listitem");

  // The side panel shows the first page, uncaptioned, and a button
  // that opens the expanded preview with every page.
  await expect(items).toHaveCount(1);
  await expect(items.first()).not.toContainText("Page 1 of 24");
  await expect(
    page.getByRole("button", { name: "See all 24 pages" }),
  ).toBeVisible();
  // The side panel has no scrolling page number.
  await expect(page.getByTestId("pdf-scroll-page")).toHaveCount(0);

  // The page's text is laid over the canvas and can be selected.
  const firstLayer = items.first().locator(".textLayer");
  await expect(firstLayer).toContainText("Page 1");
  const selected = await firstLayer.evaluate((layer) => {
    const range = document.createRange();
    range.selectNodeContents(layer);
    const selection = window.getSelection()!;
    selection.removeAllRanges();
    selection.addRange(range);
    return selection.toString();
  });
  expect(selected).toContain("Page 1");
  expect(
    await firstLayer
      .locator("span")
      .first()
      .evaluate((span) => getComputedStyle(span).userSelect),
  ).toBe("text");
  await page.evaluate(() => window.getSelection()?.removeAllRanges());

  // "See all" expands the preview, which shows every page.
  await page.getByRole("button", { name: "See all 24 pages" }).click();
  await expect(items).toHaveCount(24);
  await expect(page.getByRole("button", { name: /See all/ })).toHaveCount(0);
  await expect(items.first()).toContainText("Page 1 of 24");
  await expect(items.nth(23)).toContainText("Page 24 of 24");

  await expect(
    page.getByRole("img", { name: "Page 1 of pages.pdf" }),
  ).toBeVisible();
  await expect.poll(() => bandColour(1)).toEqual(rgb(204, 26, 26));
  // A page far below the visible area holds no pixels.
  expect(await bandColour(20)).toBeNull();

  // The landscape page keeps its own proportions before it is drawn.
  const landscape = await items
    .nth(6)
    .locator(".pdf-page")
    .evaluate((element) => {
      const box = element.getBoundingClientRect();
      return box.width / box.height;
    });
  expect(landscape).toBeCloseTo(792 / 612, 1);

  // Scrolling to page 20 shows its number at the bottom right of the panel,
  // clear of the scrollbar, and draws the page.
  const badge = page.getByTestId("pdf-scroll-page");
  await items
    .nth(19)
    .evaluate((item) => item.scrollIntoView({ block: "start" }));
  await expect(badge).toHaveClass(/is-visible/);
  await expect(badge).toHaveText("20 / 24");
  const panel = page.locator(".preview-panel.is-fullscreen");
  const [badgeBox, panelBox] = await Promise.all([
    badge.boundingBox(),
    panel.boundingBox(),
  ]);
  // It sits in the panel's bottom right corner.
  expect(badgeBox!.x + badgeBox!.width).toBeGreaterThan(
    panelBox!.x + panelBox!.width - 60,
  );
  expect(badgeBox!.y + badgeBox!.height).toBeGreaterThan(
    panelBox!.y + panelBox!.height - 60,
  );
  await expect(
    page.getByRole("img", { name: "Page 20 of pages.pdf" }),
  ).toBeInViewport();
  await expect.poll(() => bandColour(20)).toEqual(rgb(204, 153, 26));
  // Page 1 is now far above and has given its pixels back.
  await expect.poll(() => bandColour(1)).toBeNull();
  // The number fades once scrolling stops.
  await expect(badge).not.toHaveClass(/is-visible/);

  expect(pageErrors).toEqual([]);
});
