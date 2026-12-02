import { Maximize2 } from "lucide-preact";
import { useEffect, useRef, useState } from "preact/hooks";
import type {
  PDFDocumentLoadingTask,
  PDFDocumentProxy,
  PDFPageProxy,
  RenderTask,
  TextLayer,
} from "pdfjs-dist";
import workerUrl from "pdfjs-dist/build/pdf.worker.min.mjs?url";

import { LoadingSpinner } from "./loading-spinner";

/** Upper bound on one page canvas backing store, in device pixels. */
export const MAX_CANVAS_PIXELS = 16 * 1024 * 1024;
/** Pages laid out in the panel; a longer document says where the rest is. */
export const MAX_PDF_PAGES = 1000;
/** pdf.js skips embedded images larger than this many pixels. */
const MAX_IMAGE_PIXELS = 50_000_000;
/** Width used when the container has not been laid out yet. */
const FALLBACK_WIDTH = 800;
/**
 * Pages within one screen of the visible area are drawn; the others keep only
 * their size, so a long document holds a few canvases, not one per page.
 */
const LIVE_MARGIN = "100% 0px";
/** The page number in the expanded preview: its gap from the panel's
    bottom edge and the scrollbar, and how long it stays after scrolling
    stops. */
const BADGE_GAP = 16;
const BADGE_LINGER_MS = 1200;

interface ScrollPosition {
  page: number;
  /** Where the page number sits, in viewport pixels from the bottom right. */
  bottom: number;
  right: number;
  scrolling: boolean;
}

const START: ScrollPosition = {
  page: 1,
  bottom: 0,
  right: 0,
  scrolling: false,
};

/** Page sizes read in the background are applied this many at a time. */
const SIZE_BATCH = 50;
/** Pages drawn when the browser has no IntersectionObserver. */
const PAGES_WITHOUT_OBSERVER = 3;

type PdfJs = typeof import("pdfjs-dist");

let pdfjsPromise: Promise<PdfJs> | null = null;

/** Loads pdf.js on first use, as its own chunk, with a same-origin worker. */
function loadPdfJs(): Promise<PdfJs> {
  pdfjsPromise ??= import("pdfjs-dist").then(
    (pdfjs) => {
      pdfjs.GlobalWorkerOptions.workerSrc = workerUrl;
      return pdfjs;
    },
    (error: unknown) => {
      pdfjsPromise = null;
      throw error;
    },
  );
  return pdfjsPromise;
}

/**
 * Where pdf.js finds the files it loads by name. Production builds copy them
 * into a versioned directory under `assets/` (see `vite.config.ts`); the
 * development server serves them from the package itself.
 */
function pdfjsDataUrl(version: string, directory: string): string {
  const base = import.meta.env.DEV
    ? `${import.meta.env.BASE_URL}node_modules/pdfjs-dist/`
    : `${import.meta.env.BASE_URL}assets/pdfjs-${version}/`;
  return new URL(`${base}${directory}/`, document.baseURI).href;
}

type Failure = "password" | "invalid" | "network" | "render";

interface Loaded {
  pdfjs: PdfJs;
  pdf: PDFDocumentProxy;
  /** Page 1's size at scale 1, the placeholder size of pages not yet read. */
  size: PageSize;
}

type State =
  | { status: "loading" }
  | { status: "ready"; loaded: Loaded }
  | { status: "failed"; failure: Failure };

interface PageSize {
  width: number;
  height: number;
}

function classify(error: unknown): Failure {
  const name =
    error && typeof error === "object" && "name" in error
      ? String(error.name)
      : "";
  if (name === "PasswordException") return "password";
  if (name === "InvalidPDFException" || name === "FormatError")
    return "invalid";
  if (name === "ResponseException" || name === "UnexpectedResponseException")
    return "network";
  if (error instanceof TypeError) return "network";
  return "render";
}

const failureText: Record<Failure, string> = {
  password: "This PDF is password-protected.",
  invalid: "This file could not be read as a PDF.",
  network: "The PDF could not be loaded.",
  render: "This PDF could not be rendered.",
};

/**
 * Picks the render scale so the page fills `cssWidth` CSS pixels at the
 * device pixel ratio, without the canvas exceeding {@link MAX_CANVAS_PIXELS}.
 */
export function canvasScale(
  pageWidth: number,
  pageHeight: number,
  cssWidth: number,
  devicePixelRatio: number,
): number {
  if (
    !(pageWidth > 0 && pageHeight > 0) ||
    !Number.isFinite(pageWidth * pageHeight)
  ) {
    throw new RangeError("Invalid page size");
  }
  const ratio =
    Number.isFinite(devicePixelRatio) && devicePixelRatio > 0
      ? Math.min(devicePixelRatio, 4)
      : 1;
  const desired = (Math.max(cssWidth, 1) / pageWidth) * ratio;
  const ceiling = Math.sqrt(MAX_CANVAS_PIXELS / (pageWidth * pageHeight));
  return Math.min(desired, ceiling);
}

/** The nearest ancestor that scrolls vertically, or null for the viewport. */
function scrollParent(element: HTMLElement): HTMLElement | null {
  for (
    let node = element.parentElement;
    node && node !== document.body;
    node = node.parentElement
  ) {
    const overflow = getComputedStyle(node).overflowY;
    if (overflow === "auto" || overflow === "scroll") return node;
  }
  return null;
}

function pageSize(page: PDFPageProxy): PageSize {
  const { width, height } = page.getViewport({ scale: 1 });
  canvasScale(width, height, 1, 1);
  return { width, height };
}

/**
 * Shows the pages of a same-origin PDF, one canvas per page, drawn only
 * while the page is near the visible area, with selectable text over each.
 * The side panel starts with the first page and shows up to five on request;
 * the expanded preview shows every page. pdf.js fetches just the byte ranges
 * those pages need. Search, printing, and zoom are left to the browser's own
 * viewer.
 */
export function PdfPages({
  url,
  filename,
  expanded = false,
  onExpand,
}: {
  url: string;
  filename: string;
  /** The preview fills the window: show every page. */
  expanded?: boolean;
  /** Expands the preview, from the side panel's "See all pages" button. */
  onExpand?: () => void;
}) {
  const containerRef = useRef<HTMLDivElement>(null);
  const pageRefs = useRef<(HTMLLIElement | null)[]>([]);
  const [state, setState] = useState<State>({ status: "loading" });
  const [width, setWidth] = useState(0);
  const [live, setLive] = useState<ReadonlySet<number>>(new Set());
  const [position, setPosition] = useState<ScrollPosition>(START);
  const [sizes, setSizes] = useState<ReadonlyMap<number, PageSize>>(new Map());

  useEffect(() => {
    let cancelled = false;
    let loadingTask: PDFDocumentLoadingTask | null = null;
    setState({ status: "loading" });
    setLive(new Set());
    setSizes(new Map());
    setPosition(START);

    const run = async () => {
      const pdfjs = await loadPdfJs();
      if (cancelled) return;
      loadingTask = pdfjs.getDocument({
        url,
        // Same-origin requests carry the session cookie either way.
        withCredentials: false,
        // Fetch only the byte ranges drawn pages need when the server allows.
        disableRange: false,
        disableStream: true,
        disableAutoFetch: true,
        // The app CSP has no 'wasm-unsafe-eval': use the JavaScript decoders.
        useWasm: false,
        wasmUrl: pdfjsDataUrl(pdfjs.version, "wasm"),
        cMapUrl: pdfjsDataUrl(pdfjs.version, "cmaps"),
        cMapPacked: true,
        standardFontDataUrl: pdfjsDataUrl(pdfjs.version, "standard_fonts"),
        useSystemFonts: true,
        enableXfa: false,
        maxImageSize: MAX_IMAGE_PIXELS,
        canvasMaxAreaInBytes: MAX_CANVAS_PIXELS * 4,
        verbosity: pdfjs.VerbosityLevel.ERRORS,
      });
      const pdf = await loadingTask.promise;
      if (cancelled) return;
      const size = pageSize(await pdf.getPage(1));
      if (cancelled) return;
      setState({ status: "ready", loaded: { pdfjs, pdf, size } });
    };

    run().catch((error: unknown) => {
      if (cancelled) return;
      const task = loadingTask;
      loadingTask = null;
      task?.destroy().catch(() => {});
      setState({ status: "failed", failure: classify(error) });
    });

    // Destroying the loading task aborts the fetch, destroys the document,
    // and terminates its worker.
    return () => {
      cancelled = true;
      loadingTask?.destroy().catch(() => {});
    };
  }, [url]);

  // Pages are drawn at the container's width and redrawn when it changes.
  useEffect(() => {
    const container = containerRef.current;
    if (!container) return;
    const measure = () =>
      setWidth(Math.round(container.clientWidth) || FALLBACK_WIDTH);
    measure();
    if (typeof ResizeObserver === "undefined") return;
    const observer = new ResizeObserver(measure);
    observer.observe(container);
    return () => observer.disconnect();
  }, []);

  const loaded = state.status === "ready" ? state.loaded : null;
  const total = loaded?.pdf.numPages ?? 0;
  const available = Math.min(total, MAX_PDF_PAGES);
  // The side panel shows the first page; the expanded preview, every page.
  const shown = expanded ? available : Math.min(available, 1);

  // Read every page's size in the background, so boxes of pages not yet
  // drawn have their real proportions and the layout does not shift as pages
  // draw. pdf.js reads only each page's dictionary, not its content.
  useEffect(() => {
    if (!loaded) return;
    let cancelled = false;
    const read = async () => {
      let batch = new Map<number, PageSize>();
      const flush = () => {
        const done = batch;
        batch = new Map();
        setSizes((previous) => new Map([...previous, ...done]));
      };
      for (let number = 2; number <= shown; number += 1) {
        let size: PageSize;
        try {
          size = pageSize(await loaded.pdf.getPage(number));
        } catch {
          continue; // The page keeps page 1's size until it draws or fails.
        }
        if (cancelled) return;
        batch.set(number, size);
        if (batch.size === SIZE_BATCH) flush();
      }
      if (!cancelled && batch.size) flush();
    };
    void read();
    return () => {
      cancelled = true;
    };
  }, [loaded, shown]);

  // Track which pages are near the visible area, and which one is current.
  useEffect(() => {
    const container = containerRef.current;
    if (!loaded || !container) return;
    const elements = pageRefs.current.slice(0, shown);
    if (typeof IntersectionObserver === "undefined") {
      setLive(
        new Set(
          Array.from(
            { length: Math.min(shown, PAGES_WITHOUT_OBSERVER) },
            (_, index) => index + 1,
          ),
        ),
      );
      return;
    }
    const root = scrollParent(container);
    const observer = new IntersectionObserver(
      (changes) =>
        setLive((previous) => {
          const next = new Set(previous);
          for (const change of changes) {
            const number = Number(
              (change.target as HTMLElement).dataset.pageNumber,
            );
            if (change.isIntersecting) next.add(number);
            else next.delete(number);
          }
          return next;
        }),
      { root, rootMargin: LIVE_MARGIN },
    );
    for (const element of elements) if (element) observer.observe(element);

    // In the expanded preview, track the current page (the one crossing a
    // line a third of the way down the visible area). Its number sits at the
    // bottom right of the panel, clear of the scrollbar.
    const scroller: HTMLElement | Window = root ?? window;
    let frame = 0;
    let idle = 0;
    const measure = (scrolling: boolean) => {
      const box = root
        ? root.getBoundingClientRect()
        : new DOMRect(0, 0, window.innerWidth, window.innerHeight);
      const height = root ? root.clientHeight : window.innerHeight;
      const line = box.top + height / 3;
      let page = 1;
      for (const [index, element] of elements.entries()) {
        if (!element) continue;
        if (element.getBoundingClientRect().top > line) break;
        page = index + 1;
      }
      const scrollbar = root ? root.offsetWidth - root.clientWidth : 0;
      setPosition((previous) => ({
        page,
        bottom: window.innerHeight - (box.top + height) + BADGE_GAP,
        right: window.innerWidth - box.right + scrollbar + BADGE_GAP,
        scrolling: scrolling || previous.scrolling,
      }));
    };
    const update = () => {
      frame = 0;
      measure(true);
      window.clearTimeout(idle);
      idle = window.setTimeout(
        () => setPosition((previous) => ({ ...previous, scrolling: false })),
        BADGE_LINGER_MS,
      );
    };
    const onScroll = () => {
      if (!frame) frame = requestAnimationFrame(update);
    };
    const onResize = () => measure(false);
    if (expanded) {
      measure(false);
      scroller.addEventListener("scroll", onScroll, { passive: true });
      window.addEventListener("resize", onResize);
    }
    return () => {
      observer.disconnect();
      scroller.removeEventListener("scroll", onScroll);
      window.removeEventListener("resize", onResize);
      if (frame) cancelAnimationFrame(frame);
      window.clearTimeout(idle);
    };
    // The scroll container differs between the side panel and the expanded
    // preview.
  }, [loaded, shown, expanded]);

  return (
    <div class="pdf-pages" ref={containerRef}>
      {state.status === "loading" && (
        <div class="preview-loading-frame is-loading">
          <LoadingSpinner />
        </div>
      )}
      {state.status === "failed" && (
        <div class="preview-error" role="alert">
          <p>{failureText[state.failure]}</p>
          <p>Open it in a new tab or download it to view it.</p>
        </div>
      )}
      {loaded && (
        <>
          {expanded && total > 1 && (
            // The current page, at the bottom right of the panel. Each
            // page's caption carries its number for assistive technology.
            <div
              class={`pdf-scroll-page${position.scrolling ? " is-visible" : ""}`}
              aria-hidden="true"
              data-testid="pdf-scroll-page"
              style={{
                bottom: `${position.bottom}px`,
                right: `${position.right}px`,
              }}
            >
              {position.page} / {total.toLocaleString()}
            </div>
          )}
          <ol
            class="pdf-page-list"
            key={url}
            aria-label={`Pages of ${filename}`}
          >
            {Array.from({ length: shown }, (_, index) => (
              <PdfPage
                key={index}
                boxRef={(element) => {
                  pageRefs.current[index] = element;
                }}
                loaded={loaded}
                number={index + 1}
                total={total}
                filename={filename}
                width={width}
                live={live.has(index + 1)}
                caption={expanded}
                size={sizes.get(index + 1) ?? loaded.size}
              />
            ))}
          </ol>
          {!expanded && total > 1 && onExpand ? (
            // The rest of the document opens in the expanded preview.
            <button type="button" class="pdf-see-more" onClick={onExpand}>
              <span>See all {total.toLocaleString()} pages</span>
              <Maximize2 size={16} aria-hidden="true" />
            </button>
          ) : (
            total > shown && (
              <p class="pdf-pages-more">
                {shown === 1
                  ? `Page 1 of ${total.toLocaleString()}.`
                  : `Showing the first ${shown.toLocaleString()} of ${total.toLocaleString()} pages.`}{" "}
                Open the PDF in a new tab to see the rest.
              </p>
            )
          )}
        </>
      )}
    </div>
  );
}

type PageState = "idle" | "drawn" | "failed";

/**
 * One page: a box at the page's size, holding a canvas while the page is
 * near the visible area. A page that leaves that area gives its pixels back.
 */
function PdfPage({
  boxRef,
  loaded,
  number,
  total,
  filename,
  width,
  live,
  caption,
  size: knownSize,
}: {
  boxRef: (element: HTMLLIElement | null) => void;
  loaded: Loaded;
  number: number;
  total: number;
  filename: string;
  width: number;
  live: boolean;
  /** Show "Page n of N" beneath the page. */
  caption: boolean;
  /** The page's size if read, or page 1's until then. */
  size: PageSize;
}) {
  const canvasRef = useRef<HTMLCanvasElement>(null);
  const textRef = useRef<HTMLDivElement>(null);
  const [measured, setMeasured] = useState<PageSize | null>(null);
  const size = measured ?? knownSize;
  const [status, setStatus] = useState<PageState>("idle");

  useEffect(() => {
    const canvas = canvasRef.current;
    const text = textRef.current;
    if (!canvas || !text) return;
    if (!live || width === 0) {
      // Release the backing store and the text; the box keeps its size.
      canvas.width = 0;
      canvas.height = 0;
      text.replaceChildren();
      setStatus((previous) => (previous === "failed" ? previous : "idle"));
      return;
    }
    let cancelled = false;
    let renderTask: RenderTask | null = null;
    let textLayer: TextLayer | null = null;
    let page: PDFPageProxy | null = null;

    const draw = async () => {
      page = await loaded.pdf.getPage(number);
      if (cancelled) return;
      const unit = pageSize(page);
      setMeasured(unit);
      const scale = canvasScale(
        unit.width,
        unit.height,
        width,
        window.devicePixelRatio,
      );
      const viewport = page.getViewport({ scale });
      canvas.width = Math.max(1, Math.floor(viewport.width));
      canvas.height = Math.max(1, Math.floor(viewport.height));
      // Annotations are not drawn: no form widgets, links, or scripts.
      renderTask = page.render({
        canvas,
        viewport,
        annotationMode: loaded.pdfjs.AnnotationMode.DISABLE,
      });
      await renderTask.promise;
      renderTask = null;
      if (cancelled) return;
      setStatus("drawn");

      // Transparent text runs over the canvas make the text selectable and
      // readable by assistive technology. pdf.js inserts them as text nodes,
      // never as markup. A page whose text cannot be read stays an image.
      const cssScale = (canvas.clientWidth || width) / unit.width;
      text.replaceChildren();
      text.style.setProperty("--total-scale-factor", String(cssScale));
      textLayer = new loaded.pdfjs.TextLayer({
        textContentSource: page.streamTextContent(),
        container: text,
        viewport: page.getViewport({ scale: cssScale }),
      });
      await textLayer.render().catch(() => {
        if (!cancelled) text.replaceChildren();
      });
    };

    draw().catch(() => {
      if (!cancelled) setStatus("failed");
    });
    return () => {
      cancelled = true;
      renderTask?.cancel();
      textLayer?.cancel();
      // Frees the page's parsed resources; a later draw reads them again.
      page?.cleanup();
    };
  }, [loaded, number, width, live]);

  return (
    <li class="pdf-page-item" ref={boxRef} data-page-number={number}>
      <div
        class={`pdf-page${status === "drawn" ? " is-drawn" : ""}`}
        style={{ aspectRatio: `${size.width} / ${size.height}` }}
      >
        {status === "failed" ? (
          <p class="pdf-page-error">Page {number} could not be rendered.</p>
        ) : (
          <>
            <canvas
              ref={canvasRef}
              role="img"
              aria-label={`Page ${number} of ${filename}`}
            />
            <div class="textLayer" ref={textRef} />
          </>
        )}
      </div>
      {/* The side panel shows one page and says how many there are on its
          "See all" button, so only the expanded preview numbers pages. */}
      {caption && (
        <p class="pdf-page-number">
          Page {number.toLocaleString()} of {total.toLocaleString()}
        </p>
      )}
    </li>
  );
}
