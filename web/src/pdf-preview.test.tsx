import {
  act,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/preact";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const pdfjs = vi.hoisted(() => {
  /** Writes "text of page" into its container, as pdf.js writes text runs. */
  class TextLayer {
    static instances: TextLayer[] = [];
    container: HTMLElement;
    cancel = vi.fn();
    constructor({ container }: { container: HTMLElement }) {
      this.container = container;
      TextLayer.instances.push(this);
    }
    async render() {
      const span = document.createElement("span");
      span.textContent = "text of page";
      this.container.append(span);
    }
  }
  return {
    GlobalWorkerOptions: { workerSrc: "" },
    version: "0.0.0-test",
    VerbosityLevel: { ERRORS: 0 },
    AnnotationMode: { DISABLE: 0, ENABLE: 1 },
    getDocument: vi.fn(),
    TextLayer,
  };
});

vi.mock("pdfjs-dist", () => pdfjs);
vi.mock("pdfjs-dist/build/pdf.worker.min.mjs?url", () => ({
  default: "/assets/pdf.worker.min-test.mjs",
}));

import {
  canvasScale,
  MAX_CANVAS_PIXELS,
  MAX_PDF_PAGES,
  PdfPages,
} from "./pdf-preview";

function deferred<T>() {
  let resolve!: (value: T) => void;
  let reject!: (reason: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

class NamedError extends Error {
  constructor(name: string) {
    super(name);
    this.name = name;
  }
}

type RenderParameters = { canvas: HTMLCanvasElement };
type FakeTask = { promise: Promise<void>; cancel: ReturnType<typeof vi.fn> };

/**
 * Lets effects run. Preact runs them from a timer after the render, so a
 * microtask is not enough.
 */
const flushEffects = () =>
  act(() => new Promise<void>((resolve) => setTimeout(resolve, 0)));

/** A controllable stand-in for one pdf.js page. */
function fakePage(width: number, height: number) {
  const draws: ReturnType<typeof deferred<void>>[] = [];
  const tasks: FakeTask[] = [];
  const page = {
    getViewport: ({ scale }: { scale: number }) => ({
      width: width * scale,
      height: height * scale,
    }),
    render: vi.fn<(parameters: RenderParameters) => FakeTask>(() => {
      const draw = deferred<void>();
      draws.push(draw);
      const task = { promise: draw.promise, cancel: vi.fn() };
      tasks.push(task);
      return task;
    }),
    cleanup: vi.fn(),
    streamTextContent: vi.fn(() => ({ items: [] })),
    draws,
    tasks,
  };
  return page;
}

/** A controllable stand-in for one pdf.js loading task and its pages. */
function fakeDocument(numPages = 3) {
  const load = deferred<unknown>();
  // Page 2 is landscape, so per-page sizes can be told apart.
  const pages = Array.from({ length: Math.min(numPages, 5) }, (_, index) =>
    index === 1 ? fakePage(800, 600) : fakePage(600, 800),
  );
  const getPage = vi.fn(
    async (number: number) => pages[Math.min(number, pages.length) - 1]!,
  );
  const task = {
    promise: load.promise,
    destroy: vi.fn(async () => {}),
  };
  return {
    task,
    pages,
    getPage,
    open: () => load.resolve({ numPages, getPage }),
    fail: (error: unknown) => load.reject(error),
  };
}

const original = globalThis.IntersectionObserver;

/** Replaces IntersectionObserver with one the test drives by hand. */
function controlledObserver() {
  const observed: Element[] = [];
  let notify: IntersectionObserverCallback = () => undefined;
  class FakeObserver {
    constructor(callback: IntersectionObserverCallback) {
      notify = callback;
    }
    observe(element: Element) {
      observed.push(element);
    }
    disconnect() {
      observed.length = 0;
    }
    unobserve() {}
    takeRecords() {
      return [];
    }
  }
  globalThis.IntersectionObserver =
    FakeObserver as unknown as typeof IntersectionObserver;
  const report = (isIntersecting: boolean, numbers: number[]) =>
    act(() =>
      notify(
        observed
          .filter((element) =>
            numbers.includes(
              Number((element as HTMLElement).dataset.pageNumber),
            ),
          )
          .map(
            (target) =>
              ({ target, isIntersecting }) as IntersectionObserverEntry,
          ),
        {} as IntersectionObserver,
      ),
    );
  return {
    observed,
    show: (...numbers: number[]) => report(true, numbers),
    hide: (...numbers: number[]) => report(false, numbers),
  };
}

beforeEach(() => {
  pdfjs.getDocument.mockReset();
  pdfjs.TextLayer.instances.length = 0;
});

afterEach(() => {
  globalThis.IntersectionObserver = original;
});

async function openDocument(
  pdf: ReturnType<typeof fakeDocument>,
  name = "a.pdf",
  expanded = true,
) {
  pdfjs.getDocument.mockReturnValue(pdf.task);
  const view = render(
    <PdfPages
      url={`/api/pdf?path=${name}`}
      filename={name}
      expanded={expanded}
    />,
  );
  await waitFor(() => expect(pdfjs.getDocument).toHaveBeenCalledOnce());
  pdf.open();
  await screen.findByRole("list", { name: `Pages of ${name}` });
  await flushEffects();
  return view;
}

describe("PdfPages", () => {
  it("lays out every page and draws only the ones near the visible area", async () => {
    const observer = controlledObserver();
    const pdf = fakeDocument(3);
    pdfjs.getDocument.mockReturnValue(pdf.task);

    render(<PdfPages url="/api/pdf?path=a.pdf" filename="a.pdf" expanded />);
    expect(
      screen.getByRole("status", { name: "Loading preview" }),
    ).toBeInTheDocument();
    await waitFor(() => expect(pdfjs.getDocument).toHaveBeenCalledOnce());
    pdf.open();

    const list = await screen.findByRole("list", { name: "Pages of a.pdf" });
    await flushEffects();
    expect(list.querySelectorAll("li")).toHaveLength(3);
    expect(screen.queryByRole("status")).toBeNull();
    expect(observer.observed).toHaveLength(3);
    expect(pdf.pages[0]!.render).not.toHaveBeenCalled();
    // Sizes are read ahead of drawing: the landscape page 2 is already wide.
    await waitFor(() =>
      expect(
        (observer.observed[1]!.querySelector(".pdf-page") as HTMLElement).style
          .aspectRatio,
      ).toBe("800 / 600"),
    );

    observer.show(1, 2);
    await waitFor(() => expect(pdf.pages[1]!.render).toHaveBeenCalledOnce());
    expect(pdf.pages[0]!.render).toHaveBeenCalledOnce();
    expect(pdf.pages[2]!.render).not.toHaveBeenCalled();

    const first = screen.getByRole("img", { name: "Page 1 of a.pdf" });
    expect(first.tagName).toBe("CANVAS");
    expect(pdf.pages[0]!.render.mock.calls[0]?.[0]).toMatchObject({
      canvas: first,
      annotationMode: pdfjs.AnnotationMode.DISABLE,
    });
    await act(async () => pdf.pages[0]!.draws[0]!.resolve());
    expect(first.closest(".pdf-page")).toHaveClass("is-drawn");
    // Each box takes its own page's proportions once the page is read.
    expect(
      screen
        .getByRole("img", { name: "Page 2 of a.pdf" })
        .closest<HTMLElement>(".pdf-page")!.style.aspectRatio,
    ).toBe("800 / 600");
    expect(first.closest<HTMLElement>(".pdf-page")!.style.aspectRatio).toBe(
      "600 / 800",
    );
    expect(pdfjs.GlobalWorkerOptions.workerSrc).toBe(
      "/assets/pdf.worker.min-test.mjs",
    );
  });

  it("asks pdf.js for a range-loaded, script-free, WebAssembly-free document", async () => {
    controlledObserver();
    const pdf = fakeDocument();
    await openDocument(pdf);
    const options = pdfjs.getDocument.mock.calls[0]?.[0] as Record<
      string,
      unknown
    >;
    expect(options).toMatchObject({
      url: "/api/pdf?path=a.pdf",
      withCredentials: false,
      disableRange: false,
      disableStream: true,
      disableAutoFetch: true,
      useWasm: false,
      enableXfa: false,
      cMapPacked: true,
    });
    for (const key of ["cMapUrl", "standardFontDataUrl", "wasmUrl"]) {
      const value = new URL(String(options[key]));
      expect(value.origin).toBe(window.location.origin);
      expect(value.pathname.endsWith("/")).toBe(true);
    }
  });

  it("gives back a page's pixels when it leaves the visible area", async () => {
    const observer = controlledObserver();
    const pdf = fakeDocument(3);
    await openDocument(pdf);

    observer.show(1);
    await waitFor(() => expect(pdf.pages[0]!.render).toHaveBeenCalledOnce());
    const canvas = screen.getByRole("img", {
      name: "Page 1 of a.pdf",
    }) as HTMLCanvasElement;
    expect(canvas.width).toBeGreaterThan(0);

    observer.hide(1);
    expect(pdf.pages[0]!.tasks[0]!.cancel).toHaveBeenCalledOnce();
    expect(pdf.pages[0]!.cleanup).toHaveBeenCalledOnce();
    expect(canvas.width).toBe(0);
    expect(canvas.height).toBe(0);
    expect(canvas.closest(".pdf-page")).not.toHaveClass("is-drawn");

    // Coming back draws it again.
    observer.show(1);
    await waitFor(() => expect(pdf.pages[0]!.render).toHaveBeenCalledTimes(2));
  });

  it("lays out at most MAX_PDF_PAGES and says where the rest are", async () => {
    controlledObserver();
    await openDocument(fakeDocument(MAX_PDF_PAGES + 500));
    expect(
      screen.getByRole("list", { name: "Pages of a.pdf" }).children,
    ).toHaveLength(MAX_PDF_PAGES);
    expect(
      screen.getByText(/Showing the first 1,000 of 1,500 pages/),
    ).toHaveTextContent("Open the PDF in a new tab to see the rest.");
  });

  it("draws the first pages when the browser has no IntersectionObserver", async () => {
    // @ts-expect-error -- simulating an older browser
    delete globalThis.IntersectionObserver;
    const pdf = fakeDocument(5);
    await openDocument(pdf);
    await waitFor(() => expect(pdf.pages[2]!.render).toHaveBeenCalledOnce());
    expect(pdf.pages[3]!.render).not.toHaveBeenCalled();
  });

  it("marks a page that fails to draw and keeps the others", async () => {
    const observer = controlledObserver();
    const pdf = fakeDocument(3);
    await openDocument(pdf);
    observer.show(1, 2);
    await waitFor(() => expect(pdf.pages[1]!.render).toHaveBeenCalledOnce());

    await act(async () => pdf.pages[1]!.draws[0]!.reject(new Error("bad")));
    expect(
      await screen.findByText("Page 2 could not be rendered."),
    ).toBeInTheDocument();
    expect(
      screen.getByRole("img", { name: "Page 1 of a.pdf" }),
    ).toBeInTheDocument();
    expect(screen.queryByRole("alert")).toBeNull();
  });

  it("shows the first page in the side panel and expands to see the rest", async () => {
    controlledObserver();
    const onExpand = vi.fn();
    const pdf = fakeDocument(14);
    pdfjs.getDocument.mockReturnValue(pdf.task);
    render(
      <PdfPages
        url="/api/pdf?path=a.pdf"
        filename="a.pdf"
        onExpand={onExpand}
      />,
    );
    await waitFor(() => expect(pdfjs.getDocument).toHaveBeenCalledOnce());
    pdf.open();
    const list = await screen.findByRole("list", { name: "Pages of a.pdf" });
    expect(list.children).toHaveLength(1);
    // The button gives the count, so the page has no caption.
    expect(list).not.toHaveTextContent("Page 1 of 14");

    fireEvent.click(screen.getByRole("button", { name: "See all 14 pages" }));
    expect(onExpand).toHaveBeenCalledOnce();
    // The side panel itself never grows, and has no scrolling page number.
    expect(list.children).toHaveLength(1);
    expect(screen.queryByTestId("pdf-scroll-page")).toBeNull();
  });

  it("points to a new tab when the side panel cannot expand", async () => {
    controlledObserver();
    await openDocument(fakeDocument(8), "a.pdf", false);
    expect(screen.queryByRole("button", { name: /See all/ })).toBeNull();
    expect(
      screen.getByText(/Open the PDF in a new tab to see the rest\./),
    ).toHaveTextContent("Page 1 of 8.");
  });

  it("has no See all button for a single page", async () => {
    controlledObserver();
    const pdf = fakeDocument(1);
    pdfjs.getDocument.mockReturnValue(pdf.task);
    render(
      <PdfPages
        url="/api/pdf?path=a.pdf"
        filename="a.pdf"
        onExpand={vi.fn()}
      />,
    );
    await waitFor(() => expect(pdfjs.getDocument).toHaveBeenCalledOnce());
    pdf.open();
    expect(
      await screen.findByRole("list", { name: "Pages of a.pdf" }),
    ).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /See all/ })).toBeNull();
  });

  it("shows every page when expanded and the first again after", async () => {
    controlledObserver();
    const pdf = fakeDocument(14);
    const view = await openDocument(pdf, "a.pdf", false);

    view.rerender(
      <PdfPages url="/api/pdf?path=a.pdf" filename="a.pdf" expanded />,
    );
    expect(
      screen.getByRole("list", { name: "Pages of a.pdf" }).children,
    ).toHaveLength(14);
    expect(screen.queryByRole("button", { name: /See all/ })).toBeNull();

    view.rerender(<PdfPages url="/api/pdf?path=a.pdf" filename="a.pdf" />);
    expect(
      screen.getByRole("list", { name: "Pages of a.pdf" }).children,
    ).toHaveLength(1);
    // Neither switch reloads the document.
    expect(pdfjs.getDocument).toHaveBeenCalledOnce();
  });
  it("shows the page number while the expanded preview scrolls", async () => {
    controlledObserver();
    await openDocument(fakeDocument(5));
    const badge = screen.getByTestId("pdf-scroll-page");
    expect(badge).not.toHaveClass("is-visible");

    // jsdom lays nothing out, so every page counts as above the line.
    fireEvent.scroll(window);
    await waitFor(() => expect(badge).toHaveClass("is-visible"));
    expect(badge).toHaveTextContent("5 / 5");
  });

  it("lays selectable text over a drawn page and drops it when the page leaves", async () => {
    const observer = controlledObserver();
    const pdf = fakeDocument(2);
    await openDocument(pdf);
    observer.show(1);
    await waitFor(() => expect(pdf.pages[0]!.render).toHaveBeenCalledOnce());
    await act(async () => pdf.pages[0]!.draws[0]!.resolve());

    const box = screen
      .getByRole("img", { name: "Page 1 of a.pdf" })
      .closest("li")!;
    await waitFor(() => expect(box).toHaveTextContent("text of page"));
    const layer = pdfjs.TextLayer.instances.at(-1)!;
    expect(layer.container).toHaveClass("textLayer");
    expect(pdf.pages[0]!.streamTextContent).toHaveBeenCalledOnce();
    // The runs are scaled to the page's CSS size.
    expect(
      layer.container.style.getPropertyValue("--total-scale-factor"),
    ).not.toBe("");

    observer.hide(1);
    expect(layer.cancel).toHaveBeenCalledOnce();
    expect(box).not.toHaveTextContent("text of page");
  });

  it.each([
    ["PasswordException", "This PDF is password-protected."],
    ["InvalidPDFException", "This file could not be read as a PDF."],
    ["ResponseException", "The PDF could not be loaded."],
    ["AbortException", "This PDF could not be rendered."],
  ])(
    "explains a %s and points to the other ways to open the file",
    async (name, message) => {
      controlledObserver();
      const pdf = fakeDocument();
      pdfjs.getDocument.mockReturnValue(pdf.task);

      render(<PdfPages url="/api/pdf?path=b.pdf" filename="b.pdf" />);
      await waitFor(() => expect(pdfjs.getDocument).toHaveBeenCalledOnce());
      pdf.fail(new NamedError(name));

      const alert = await screen.findByRole("alert");
      expect(alert).toHaveTextContent(message);
      expect(alert).toHaveTextContent(
        "Open it in a new tab or download it to view it.",
      );
      expect(screen.queryByRole("img")).toBeNull();
      expect(screen.queryByRole("status")).toBeNull();
      expect(pdf.task.destroy).toHaveBeenCalledOnce();
    },
  );

  it("reports a document whose first page has no size", async () => {
    controlledObserver();
    const pdf = fakeDocument();
    pdf.pages[0]!.getViewport = () => ({ width: 0, height: 0 });
    pdfjs.getDocument.mockReturnValue(pdf.task);

    render(<PdfPages url="/api/pdf?path=c.pdf" filename="c.pdf" />);
    await waitFor(() => expect(pdfjs.getDocument).toHaveBeenCalledOnce());
    pdf.open();

    expect(await screen.findByRole("alert")).toHaveTextContent(
      "This PDF could not be rendered.",
    );
    expect(pdf.pages[0]!.render).not.toHaveBeenCalled();
  });

  it("destroys the loading task when unmounted while loading", async () => {
    const pdf = fakeDocument();
    pdfjs.getDocument.mockReturnValue(pdf.task);

    const view = render(
      <PdfPages url="/api/pdf?path=d.pdf" filename="d.pdf" />,
    );
    await waitFor(() => expect(pdfjs.getDocument).toHaveBeenCalledOnce());
    view.unmount();

    expect(pdf.task.destroy).toHaveBeenCalledOnce();
    pdf.open();
    await Promise.resolve();
    expect(pdf.getPage).not.toHaveBeenCalled();
  });

  it("cancels drawing and destroys the document when unmounted", async () => {
    const observer = controlledObserver();
    const pdf = fakeDocument();
    const view = await openDocument(pdf);
    observer.show(1);
    await waitFor(() => expect(pdf.pages[0]!.render).toHaveBeenCalledOnce());
    view.unmount();

    expect(pdf.pages[0]!.tasks[0]!.cancel).toHaveBeenCalledOnce();
    expect(pdf.task.destroy).toHaveBeenCalledOnce();
  });

  it("never lets a superseded document paint or change the state", async () => {
    const observer = controlledObserver();
    const first = fakeDocument();
    const second = fakeDocument();
    pdfjs.getDocument
      .mockReturnValueOnce(first.task)
      .mockReturnValueOnce(second.task);

    const view = render(
      <PdfPages url="/api/pdf?path=first.pdf" filename="first.pdf" expanded />,
    );
    await waitFor(() => expect(pdfjs.getDocument).toHaveBeenCalledOnce());
    first.open();
    await screen.findByRole("list", { name: "Pages of first.pdf" });
    await flushEffects();
    observer.show(1);
    await waitFor(() => expect(first.pages[0]!.render).toHaveBeenCalledOnce());

    view.rerender(
      <PdfPages
        url="/api/pdf?path=second.pdf"
        filename="second.pdf"
        expanded
      />,
    );
    expect(first.pages[0]!.tasks[0]!.cancel).toHaveBeenCalledOnce();
    expect(first.task.destroy).toHaveBeenCalledOnce();
    await waitFor(() => expect(pdfjs.getDocument).toHaveBeenCalledTimes(2));

    second.open();
    await screen.findByRole("list", { name: "Pages of second.pdf" });
    await flushEffects();
    observer.show(1);
    await waitFor(() => expect(second.pages[0]!.render).toHaveBeenCalledOnce());
    const image = screen.getByRole("img", { name: "Page 1 of second.pdf" });

    // The stale render targeted a different, detached canvas.
    const staleCanvas = first.pages[0]!.render.mock.calls[0]?.[0].canvas;
    expect(staleCanvas).not.toBe(image);
    expect(staleCanvas?.isConnected).toBe(false);
    expect(second.pages[0]!.render.mock.calls[0]?.[0].canvas).toBe(image);

    // A late completion of the first document changes nothing.
    await act(async () => first.pages[0]!.draws[0]!.resolve());
    expect(screen.getByRole("img", { name: "Page 1 of second.pdf" })).toBe(
      image,
    );
    expect(screen.queryByRole("alert")).toBeNull();
  });

  it("ignores a superseded document that fails late", async () => {
    const first = fakeDocument();
    const second = fakeDocument();
    pdfjs.getDocument
      .mockReturnValueOnce(first.task)
      .mockReturnValueOnce(second.task);

    const view = render(
      <PdfPages url="/api/pdf?path=first.pdf" filename="first.pdf" expanded />,
    );
    await waitFor(() => expect(pdfjs.getDocument).toHaveBeenCalledOnce());
    view.rerender(
      <PdfPages
        url="/api/pdf?path=second.pdf"
        filename="second.pdf"
        expanded
      />,
    );
    await waitFor(() => expect(pdfjs.getDocument).toHaveBeenCalledTimes(2));
    first.fail(new NamedError("InvalidPDFException"));
    await Promise.resolve();

    expect(screen.queryByRole("alert")).toBeNull();
    expect(
      screen.getByRole("status", { name: "Loading preview" }),
    ).toBeInTheDocument();
    expect(first.getPage).not.toHaveBeenCalled();
  });
});

describe("canvasScale", () => {
  it("fills the container width at the device pixel ratio", () => {
    expect(canvasScale(600, 800, 300, 2)).toBeCloseTo(1);
    expect(canvasScale(600, 800, 600, 1)).toBeCloseTo(1);
  });

  it("caps the canvas backing store", () => {
    const scale = canvasScale(612, 792, 4000, 3);
    const pixels = 612 * scale * (792 * scale);
    expect(pixels).toBeLessThanOrEqual(MAX_CANVAS_PIXELS + 1);
    expect(pixels).toBeGreaterThan(MAX_CANVAS_PIXELS * 0.99);
  });

  it("bounds hostile device pixel ratios", () => {
    expect(canvasScale(600, 800, 600, Number.NaN)).toBeCloseTo(1);
    expect(canvasScale(600, 800, 60, 1000)).toBeCloseTo(0.4);
  });

  it("rejects degenerate page sizes", () => {
    for (const [width, height] of [
      [0, 800],
      [600, -1],
      [Number.NaN, 800],
      [Number.MAX_VALUE, Number.MAX_VALUE],
    ] as const) {
      expect(() => canvasScale(width, height, 600, 1)).toThrow(RangeError);
    }
  });
});
