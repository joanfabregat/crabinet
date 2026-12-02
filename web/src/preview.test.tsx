import {
  fireEvent,
  render,
  screen,
  waitFor,
  within,
} from "@testing-library/preact";
import { afterEach, describe, expect, it, vi } from "vitest";

import {
  ApiError,
  type ApiClient,
  type DirectoryPage,
  type PreviewDocument,
  type Session,
} from "./api";
import { App } from "./app";
import type { BrowserNavigation, BrowserRoute } from "./navigation";

// pdf.js does not run in jsdom; the panel's contract is which component it
// mounts and with what URL. pdf-preview.test.tsx covers the renderer itself.
vi.mock("./pdf-preview", () => ({
  PdfPages: ({
    url,
    filename,
    expanded,
  }: {
    url: string;
    filename: string;
    expanded: boolean;
  }) => (
    <div
      data-testid="pdf-pages"
      data-url={url}
      data-filename={filename}
      data-expanded={String(expanded)}
    />
  ),
}));

const session: Session = {
  user: { id: "u-1", username: "joan", displayName: "Joan" },
  shares: [{ id: "docs", name: "Documents", access: "read" }],
  preferences: {
    showHiddenFiles: true,
    theme: "system",
    autosave: true,
    wrapLines: false,
  },
  csrfToken: "memory-only-csrf",
};

const files: DirectoryPage = {
  shareId: "docs",
  path: "",
  entries: [
    { name: "unsafe.md", kind: "file", size: 42 },
    { name: "demo.html", kind: "file", size: 42 },
    { name: "code.rs", kind: "file", size: 42 },
    { name: "photo.png", kind: "file", size: 2048 },
  ],
};

class MemoryNavigation implements BrowserNavigation {
  private route: BrowserRoute;
  private readonly listeners = new Set<(route: BrowserRoute) => void>();
  readonly visits: BrowserRoute[] = [];

  constructor(route: BrowserRoute = { shareId: "docs", path: "" }) {
    this.route = route;
  }

  current() {
    return this.route;
  }

  go(route: BrowserRoute) {
    this.route = route;
    this.visits.push(route);
    this.listeners.forEach((listener) => listener(route));
  }

  subscribe(listener: (route: BrowserRoute) => void) {
    this.listeners.add(listener);
    return () => this.listeners.delete(listener);
  }

  restore(route: BrowserRoute) {
    this.route = route;
    this.listeners.forEach((listener) => listener(route));
  }
}

function previewDocument(
  source: string,
  overrides: Partial<PreviewDocument> = {},
): PreviewDocument {
  return {
    kind: "text",
    source,
    size: new TextEncoder().encode(source).byteLength,
    truncated: false,
    ...overrides,
  };
}

function fakeApi(overrides: Partial<ApiClient> = {}): ApiClient {
  return {
    search:
      overrides.search ??
      vi.fn(async () => ({ entries: [], indexing: false, incomplete: false })),
    session: overrides.session ?? vi.fn(async () => session),
    authMethods:
      overrides.authMethods ??
      vi.fn(async () => ({ passwordEnabled: true, oidcEnabled: false })),
    login: overrides.login ?? vi.fn(async () => session),
    logout: overrides.logout ?? vi.fn(async () => undefined),
    passkeys: overrides.passkeys ?? vi.fn(async () => []),
    startPasskeyRegistration: overrides.startPasskeyRegistration ?? vi.fn(),
    finishPasskeyRegistration: overrides.finishPasskeyRegistration ?? vi.fn(),
    startPasskeyLogin: overrides.startPasskeyLogin ?? vi.fn(),
    finishPasskeyLogin: overrides.finishPasskeyLogin ?? vi.fn(),
    renamePasskey: overrides.renamePasskey ?? vi.fn(),
    removePasskey: overrides.removePasskey ?? vi.fn(),
    updateDefaultFolder:
      overrides.updateDefaultFolder ?? vi.fn(async (folder) => folder),
    updatePreferences:
      overrides.updatePreferences ??
      vi.fn(async (update) => ({ ...session.preferences, ...update })),
    directory: overrides.directory ?? vi.fn(async () => files),
    preview:
      overrides.preview ?? vi.fn(async () => previewDocument("plain text")),
    metadata: overrides.metadata ?? vi.fn(),
    checkArchive: overrides.checkArchive ?? vi.fn(),
    folderSize: overrides.folderSize ?? vi.fn(),
    text: overrides.text ?? vi.fn(),
    createDirectory: overrides.createDirectory ?? vi.fn(),
    localArchive: overrides.localArchive ?? vi.fn(),
    createFile: overrides.createFile ?? vi.fn(),
    changePermissions: overrides.changePermissions ?? vi.fn(),
    saveText: overrides.saveText ?? vi.fn(),
    moveEntry: overrides.moveEntry ?? vi.fn(),
    deleteEntry: overrides.deleteEntry ?? vi.fn(),
    deleteEntryPermanently: overrides.deleteEntryPermanently ?? vi.fn(),
    trash:
      overrides.trash ?? vi.fn(async (shareId) => ({ shareId, items: [] })),
    restoreTrash: overrides.restoreTrash ?? vi.fn(),
    purgeTrash: overrides.purgeTrash ?? vi.fn(),
    emptyTrash: overrides.emptyTrash ?? vi.fn(),
    uploadFile: overrides.uploadFile ?? vi.fn(),
  };
}

afterEach(() => vi.unstubAllGlobals());

describe("secure file previews", () => {
  it("reloads the open preview when its directory reports a file change", async () => {
    class TestEventSource extends EventTarget {
      static instance: TestEventSource;
      readyState = 1;

      constructor() {
        super();
        TestEventSource.instance = this;
      }

      close() {}
    }
    vi.stubGlobal("EventSource", TestEventSource);
    const preview = vi
      .fn()
      .mockResolvedValueOnce(previewDocument("before save"))
      .mockResolvedValue(previewDocument("after save"));
    const api = fakeApi({ preview });

    render(<App api={api} navigation={new MemoryNavigation()} />);
    fireEvent.click(await screen.findByRole("link", { name: "code.rs" }));
    expect(await screen.findByLabelText("File source")).toHaveTextContent(
      "before save",
    );

    const row = screen.getByRole("link", { name: "code.rs" });
    const source = screen.getByLabelText("File source");

    TestEventSource.instance.dispatchEvent(new Event("invalidate"));
    await waitFor(() =>
      expect(screen.getByLabelText("File source")).toHaveTextContent(
        "after save",
      ),
    );
    expect(preview).toHaveBeenCalledTimes(2);
    // Updated in place: neither the list nor the preview went through a
    // loading state, which would have replaced these elements.
    expect(screen.getByRole("link", { name: "code.rs" })).toBe(row);
    expect(screen.getByLabelText("File source")).toBe(source);
  });

  it("closes the open preview when its file is deleted outside Crabinet", async () => {
    class TestEventSource extends EventTarget {
      static instance: TestEventSource;
      readyState = 1;

      constructor() {
        super();
        TestEventSource.instance = this;
      }

      close() {}
    }
    vi.stubGlobal("EventSource", TestEventSource);
    const directory = vi
      .fn<ApiClient["directory"]>()
      .mockResolvedValueOnce(files)
      .mockResolvedValue({
        ...files,
        entries: files.entries.filter((entry) => entry.name !== "code.rs"),
      });
    const preview = vi
      .fn()
      .mockResolvedValueOnce(previewDocument("still here"))
      .mockRejectedValue(
        new ApiError("not-found", "gone", { code: "not_found", status: 404 }),
      );
    const navigation = new MemoryNavigation();

    render(
      <App api={fakeApi({ directory, preview })} navigation={navigation} />,
    );
    fireEvent.click(await screen.findByRole("link", { name: "code.rs" }));
    expect(await screen.findByLabelText("File source")).toHaveTextContent(
      "still here",
    );

    TestEventSource.instance.dispatchEvent(new Event("invalidate"));

    expect(
      await screen.findByText(
        "code.rs is no longer available. It may have been deleted or moved.",
      ),
    ).toBeVisible();
    expect(
      screen.queryByRole("complementary", { name: "code.rs" }),
    ).not.toBeInTheDocument();
    expect(screen.queryByText("Try preview again")).not.toBeInTheDocument();
    expect(navigation.current()).toEqual({ shareId: "docs", path: "" });
  });

  it("closes a deep-linked preview of a file that no longer exists", async () => {
    const navigation = new MemoryNavigation({
      shareId: "docs",
      path: "",
      previewPath: "gone.txt",
    });
    render(
      <App
        api={fakeApi({
          preview: vi
            .fn()
            .mockRejectedValue(
              new ApiError("not-found", "gone", { status: 404 }),
            ),
        })}
        navigation={navigation}
      />,
    );

    expect(
      await screen.findByText(
        "gone.txt is no longer available. It may have been deleted or moved.",
      ),
    ).toBeVisible();
    expect(
      screen.queryByRole("complementary", { name: "gone.txt" }),
    ).not.toBeInTheDocument();
    expect(navigation.current()).toEqual({ shareId: "docs", path: "" });
  });

  it("offers diagram and source tabs for standalone Mermaid previews", async () => {
    const source = "flowchart LR\nA --> B";
    render(
      <App
        api={fakeApi({
          preview: vi.fn(async () =>
            previewDocument(source, { kind: "code", language: "mermaid" }),
          ),
        })}
        navigation={new MemoryNavigation()}
      />,
    );
    fireEvent.click(await screen.findByRole("link", { name: "code.rs" }));
    expect(
      await screen.findByRole("tab", { name: "Diagram", exact: true }),
    ).toBeInTheDocument();
    expect(
      document.querySelector('iframe[title="Mermaid diagram"]'),
    ).toHaveAttribute("sandbox", "allow-scripts");
    fireEvent.click(screen.getByRole("tab", { name: "Source", exact: true }));
    expect(screen.getByLabelText("Mermaid source").textContent).toBe(source);
    expect(document.querySelector("iframe")).toBeNull();
  });

  it("renders hostile code as text, supports wrapping, and never writes storage", async () => {
    const source =
      '<img src=x onerror="alert(1)"><script>localStorage.pwned=1</script>';
    const storageSpy = vi.spyOn(Storage.prototype, "setItem");
    const api = fakeApi({
      preview: vi.fn(async () =>
        previewDocument(source, { kind: "code", language: "javascript" }),
      ),
    });

    render(<App api={api} navigation={new MemoryNavigation()} />);
    fireEvent.click(await screen.findByRole("link", { name: "code.rs" }));

    const sourceRegion = await screen.findByLabelText("File source");
    expect(sourceRegion).toHaveTextContent(source);
    expect(sourceRegion).toHaveClass("source-code-wrap");
    expect(document.querySelector("main img")).toBeNull();
    expect(document.querySelector("script")).toBeNull();
    expect(storageSpy).not.toHaveBeenCalled();

    const wrapToggle = screen.getByRole("checkbox", { name: "Wrap lines" });
    expect(wrapToggle).toBeChecked();
    fireEvent.click(wrapToggle);
    expect(sourceRegion).not.toHaveClass("source-code-wrap");
    expect(wrapToggle).not.toBeChecked();
    storageSpy.mockRestore();
  });

  it("offers keyboard-operated Markdown modes without activating hostile markup", async () => {
    const hostile = [
      "# Safe heading",
      "<script>top.location='https://attacker.invalid'</script>",
      "![beacon](https://attacker.invalid/pixel)",
      "[run](javascript:alert(document.cookie))",
      '<form action="/api/v1/auth/logout"><button>submit</button></form>',
    ].join("\n\n");
    const api = fakeApi({
      preview: vi.fn(async () =>
        previewDocument(hostile, {
          kind: "markdown_source",
          language: "markdown",
        }),
      ),
    });

    render(<App api={api} navigation={new MemoryNavigation()} />);
    fireEvent.click(await screen.findByRole("link", { name: "unsafe.md" }));

    const readable = await screen.findByRole("tab", { name: "Readable" });
    expect(readable).toHaveAttribute("aria-selected", "true");
    expect(
      await screen.findByRole("heading", { name: "Safe heading" }),
    ).toBeVisible();
    expect(screen.getByTestId("markdown-document")).toHaveTextContent("beacon");
    expect(screen.getByTestId("markdown-document")).not.toHaveTextContent(
      "top.location",
    );
    expect(
      screen
        .getByTestId("markdown-document")
        .querySelector("script, img, form"),
    ).toBeNull();
    expect(document.querySelector('a[href^="javascript:"]')).toBeNull();

    fireEvent.keyDown(readable, { key: "ArrowRight" });
    const sourceTab = screen.getByRole("tab", { name: "Source" });
    expect(sourceTab).toHaveAttribute("aria-selected", "true");
    expect(sourceTab).toHaveFocus();
    expect(screen.getByLabelText("Markdown source").textContent).toBe(hostile);

    fireEvent.keyDown(sourceTab, { key: "Home" });
    expect(readable).toHaveAttribute("aria-selected", "true");
    expect(readable).toHaveFocus();
  });

  it("copies a Markdown file's source beside the info button and confirms it", async () => {
    const writeText = vi.fn().mockResolvedValue(undefined);
    const clipboard = Object.getOwnPropertyDescriptor(
      Navigator.prototype,
      "clipboard",
    );
    Object.defineProperty(Navigator.prototype, "clipboard", {
      configurable: true,
      get: () => ({ writeText }),
    });
    try {
      const api = fakeApi({
        preview: vi.fn(async () =>
          previewDocument("# Notes\n\nline two", {
            kind: "markdown_source",
            language: "markdown",
          }),
        ),
      });
      render(<App api={api} navigation={new MemoryNavigation()} />);
      fireEvent.click(await screen.findByRole("link", { name: "unsafe.md" }));

      const copy = await screen.findByRole("button", { name: "Copy source" });
      expect(copy).toHaveAttribute("data-tooltip", "Copy source");
      expect(copy.closest(".preview-tabs-row")).not.toBeNull();
      fireEvent.click(copy);

      await waitFor(() =>
        expect(writeText).toHaveBeenCalledWith("# Notes\n\nline two"),
      );
      expect(
        await screen.findByText("Copied the source of unsafe.md."),
      ).toBeVisible();
    } finally {
      if (clipboard) {
        Object.defineProperty(Navigator.prototype, "clipboard", clipboard);
      } else {
        Reflect.deleteProperty(Navigator.prototype, "clipboard");
      }
    }
  });

  it("uses rendered and inert-source HTML tabs in an empty-sandbox iframe", async () => {
    const api = fakeApi({
      preview: vi.fn(async () =>
        previewDocument("<script>alert(1)</script>", {
          kind: "html_source",
          language: "html",
          openable: true,
          renderable: true,
        }),
      ),
    });
    const navigation = new MemoryNavigation({
      shareId: "docs",
      path: "",
      previewPath: "demo.html",
    });

    render(<App api={api} navigation={navigation} />);

    const panel = await screen.findByRole("complementary", {
      name: "demo.html",
    });
    const frame = await within(panel).findByTitle(
      "Sandboxed HTML preview for demo.html",
    );
    expect(frame).toHaveAttribute("sandbox", "");
    expect(frame).toHaveAttribute(
      "src",
      "/api/v1/shares/docs/preview/html/rendered?path=demo.html&v=0-0",
    );
    expect(frame.getAttribute("sandbox")?.split(/\s+/).filter(Boolean)).toEqual(
      [],
    );
    expect(
      within(panel).getByRole("button", {
        name: /Scripts, forms, navigation, storage, popups, and network requests are disabled/,
      }),
    ).toBeInTheDocument();
    const renderedNewTab = within(panel).getByRole("link", {
      name: "Open rendered HTML in new tab",
    });
    // The new tab opens Crabinet's own viewer, never the rendered endpoint
    // as a top-level document that could navigate itself.
    expect(renderedNewTab).toHaveAttribute(
      "href",
      "/docs/demo.html?view=rendered",
    );
    expect(renderedNewTab).toHaveAttribute("target", "_blank");
    expect(renderedNewTab).toHaveAttribute("rel", "noopener noreferrer");
    expect(
      Array.from(document.querySelectorAll("a[href]")).filter((link) =>
        link.getAttribute("href")?.includes("/preview/html/rendered"),
      ),
    ).toEqual([]);
    fireEvent.click(within(panel).getByRole("tab", { name: "Source" }));
    expect(frame).toHaveAttribute(
      "src",
      "/api/v1/shares/docs/preview/html?path=demo.html&v=0-0",
    );
    // The panel keeps one new-tab link, for the rendered viewer. The file
    // toolbar's Open in new tab action opens the inert plain-text source
    // from the inline route, so there is no second source link.
    expect(
      within(panel).getByRole("link", {
        name: "Open rendered HTML in new tab",
      }),
    ).toHaveAttribute("href", "/docs/demo.html?view=rendered");
    expect(
      within(panel).queryByRole("link", {
        name: "Open HTML source in new tab",
      }),
    ).not.toBeInTheDocument();
    const sourceNewTab = within(panel).getByRole("link", {
      name: "Open demo.html in a new tab",
    });
    expect(sourceNewTab).toHaveAttribute(
      "href",
      "/api/v1/shares/docs/open?path=demo.html",
    );
    expect(sourceNewTab).toHaveAttribute("target", "_blank");
    expect(sourceNewTab).toHaveAttribute("rel", "noopener noreferrer");
    expect(
      within(panel).getByRole("link", { name: "Download demo.html" }),
    ).toHaveAttribute("href", "/api/v1/shares/docs/download?path=demo.html");
    expect(
      within(panel).getByRole("link", { name: "Download demo.html" }),
    ).toHaveAttribute("data-tooltip", "Download demo.html");
    expect(
      within(panel).getByRole("link", { name: "Download demo.html" }),
    ).not.toHaveAttribute("title");
  });

  it("shows rendered HTML full-window only inside the empty-sandbox iframe", async () => {
    const preview = vi.fn(async () =>
      previewDocument('<a href="https://example.com/">away</a>', {
        kind: "html_source",
        language: "html",
        renderable: true,
      }),
    );
    const directory = vi.fn(async () => files);
    const api = fakeApi({ preview, directory });
    const navigation = new MemoryNavigation({
      shareId: "docs",
      path: "site/demo.html",
      view: "rendered",
    });

    render(<App api={api} navigation={navigation} />);

    const title = await screen.findByRole("heading", {
      name: "demo.html",
      level: 1,
    });
    await waitFor(() => expect(title).toHaveFocus());
    expect(screen.getByText("in site")).toBeInTheDocument();
    const frame = await screen.findByTitle(
      "Sandboxed HTML preview for demo.html",
    );
    expect(frame.tagName).toBe("IFRAME");
    expect(frame).toHaveAttribute("sandbox", "");
    expect(frame).toHaveAttribute("referrerpolicy", "no-referrer");
    expect(frame).toHaveAttribute(
      "src",
      "/api/v1/shares/docs/preview/html/rendered?path=site%2Fdemo.html",
    );
    expect(preview).toHaveBeenCalledWith(
      "docs",
      "site/demo.html",
      expect.any(AbortSignal),
    );
    // The viewer is not the file browser: no listing, tree, or file actions.
    expect(directory).not.toHaveBeenCalled();
    expect(screen.queryByRole("button", { name: "Sign out" })).toBeNull();
    expect(
      Array.from(document.querySelectorAll("a[href]")).filter((link) =>
        link.getAttribute("href")?.startsWith("/api/"),
      ),
    ).toEqual([]);

    const back = screen.getByRole("link", { name: "Back to folder" });
    expect(back).toHaveAttribute("href", "/docs/site/demo.html");
    expect(back).not.toHaveAttribute("target");
    fireEvent.click(back);
    expect(navigation.visits.at(-1)).toEqual({
      shareId: "docs",
      path: "site",
      previewPath: "site/demo.html",
    });
    expect(
      await screen.findByRole("complementary", { name: "demo.html" }),
    ).toBeInTheDocument();
  });

  it("does not frame a file that is not HTML in the rendered viewer", async () => {
    const api = fakeApi({
      preview: vi.fn(async () => previewDocument("plain text")),
    });
    render(
      <App
        api={api}
        navigation={
          new MemoryNavigation({
            shareId: "docs",
            path: "notes.txt",
            view: "rendered",
          })
        }
      />,
    );

    expect(await screen.findByRole("alert")).toHaveTextContent(
      "This file is not HTML",
    );
    expect(document.querySelector("iframe")).toBeNull();
  });

  it("returns to sign-in when the rendered viewer's session has expired", async () => {
    const api = fakeApi({
      preview: vi.fn(async () => {
        throw new ApiError("unauthorized", "expired", { status: 401 });
      }),
    });
    render(
      <App
        api={api}
        navigation={
          new MemoryNavigation({
            shareId: "docs",
            path: "demo.html",
            view: "rendered",
          })
        }
      />,
    );

    expect(
      await screen.findByRole("heading", { name: "Sign in to Crabinet" }),
    ).toBeInTheDocument();
    expect(document.querySelector("iframe")).toBeNull();
  });

  it("preserves deep links and restores focus to the opening file on close", async () => {
    const navigation = new MemoryNavigation();
    render(<App api={fakeApi()} navigation={navigation} />);

    const trigger = await screen.findByRole("link", { name: "code.rs" });
    fireEvent.click(trigger);
    expect(navigation.visits.at(-1)).toEqual({
      shareId: "docs",
      path: "",
      previewPath: "code.rs",
    });
    const previewHeading = await screen.findByRole("heading", {
      name: "code.rs",
    });
    await waitFor(() => expect(previewHeading).toHaveFocus());

    fireEvent.click(
      screen.getByRole("button", { name: "Close preview of code.rs" }),
    );
    expect(navigation.visits.at(-1)).toEqual({ shareId: "docs", path: "" });
    expect(trigger).toHaveFocus();
    expect(
      screen.queryByRole("complementary", { name: "code.rs" }),
    ).not.toBeInTheDocument();
  });

  it("returns to four details when Unix metadata display is disabled", async () => {
    const navigation = new MemoryNavigation({
      shareId: "docs",
      path: "",
      previewPath: "code.rs",
    });
    const api = fakeApi({
      session: vi.fn(async () => ({ ...session, showUnixMetadata: false })),
    });
    render(<App api={api} navigation={navigation} />);
    await screen.findByLabelText("File source");
    const details = screen.getByLabelText("File details");
    expect(details.querySelectorAll("dt")).toHaveLength(4);
    expect(within(details).queryByText("Permissions")).not.toBeInTheDocument();
    expect(within(details).queryByText("Owner")).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Expand preview" }));
    expect(details).toHaveClass("preview-metadata-basic");
  });

  it.each([
    { ownerUser: "alice", ownerGroup: "staff", owner: "alice : staff" },
    { ownerUser: undefined, ownerGroup: undefined, owner: "1000 : 100" },
    {
      ownerUser: "<b>alice</b>",
      ownerGroup: undefined,
      owner: "<b>alice</b> : 100",
    },
  ])(
    "opens an expanded modal raster preview with owner $owner",
    async ({ ownerUser, ownerGroup, owner }) => {
      const navigation = new MemoryNavigation({
        shareId: "docs",
        path: "",
        previewPath: "photo.png",
      });
      const api = fakeApi({
        preview: vi.fn<ApiClient["preview"]>(async () => ({
          kind: "image",
          source: "",
          mimeType: "image/png",
          width: 800,
          height: 600,
          size: 2048,
          truncated: false,
          openable: true,
        })),
        metadata: vi.fn(async () => ({
          shareId: "docs",
          path: "photo.png",
          name: "photo.png",
          kind: "file" as const,
          size: 2048,
          modifiedAtMs: 1_699_000_000_000,
          accessedAtMs: 1_700_000_000_000,
          createdAtMs: 1_690_000_000_000,
          mode: "0600",
          uid: 1000,
          gid: 100,
          ownerUser,
          ownerGroup,
          etag: 'W/"photo"',
        })),
      });
      render(<App api={api} navigation={navigation} />);

      const image = await screen.findByRole("img", {
        name: "Preview of photo.png",
      });
      expect(image).toHaveAttribute(
        "src",
        "/api/v1/shares/docs/preview/image?path=photo.png&v=0-0",
      );
      // The toolbar action is the only new-tab link; the image is not a link.
      const imageLink = screen.getByRole("link", {
        name: "Open photo.png in a new tab",
      });
      expect(imageLink).toHaveAttribute(
        "href",
        "/api/v1/shares/docs/open?path=photo.png",
      );
      expect(imageLink).toHaveAttribute("target", "_blank");
      expect(imageLink).toHaveAttribute("rel", "noopener noreferrer");
      expect(image.closest("a")).toBeNull();
      expect(image).toHaveAttribute("draggable", "false");
      expect(screen.getByText(/800 × 600/)).toBeVisible();
      expect(
        screen.queryByRole("button", { name: "Reset zoom" }),
      ).not.toBeInTheDocument();
      expect(
        screen.queryByRole("button", { name: "Zoom out" }),
      ).not.toBeInTheDocument();
      expect(
        screen.queryByRole("button", { name: "Zoom in" }),
      ).not.toBeInTheDocument();
      fireEvent.click(screen.getByRole("button", { name: "Expand preview" }));
      expect(navigation.visits.at(-1)).toEqual({
        shareId: "docs",
        path: "",
        previewPath: "photo.png",
        previewMode: "full",
      });
      const fullScreenPanel = screen.getByRole("dialog", {
        name: "photo.png",
      });
      expect(fullScreenPanel).toHaveClass("is-fullscreen");
      expect(screen.getByText("Expanded preview")).toBeVisible();
      expect(
        screen.getByRole("button", { name: "Restore side preview" }),
      ).toHaveAttribute("data-tooltip", "Restore side preview");
      expect(document.querySelector(".preview-modal-backdrop")).toBeVisible();
      expect(document.documentElement).toHaveClass("preview-fullscreen-open");
      const details = screen.getByLabelText("File details");
      expect(details.querySelectorAll("dt")).toHaveLength(6);
      expect(within(details).getByText("Permissions")).toBeVisible();
      expect(within(details).getByText("0600")).toBeVisible();
      const ownerLabel = within(details).getByText(owner);
      expect(ownerLabel).toBeVisible();
      expect(ownerLabel).toHaveAttribute(
        "title",
        "User ID 1000 · Group ID 100",
      );
      expect(ownerLabel.querySelector("b")).toBeNull();
      expect(details).toHaveTextContent("2.0 kB");
      expect(details).toHaveTextContent("image/png");
      expect(details).not.toHaveTextContent("Unavailable");

      fireEvent.click(document.querySelector(".preview-modal-backdrop")!);
      expect(navigation.visits.at(-1)).toEqual({
        shareId: "docs",
        path: "",
        previewPath: "photo.png",
        previewMode: "side",
      });
      await waitFor(() =>
        expect(document.documentElement).not.toHaveClass(
          "preview-fullscreen-open",
        ),
      );

      fireEvent.click(screen.getByRole("button", { name: "Expand preview" }));
      fireEvent.keyDown(window, { key: "Escape" });
      expect(navigation.visits.at(-1)).toEqual({
        shareId: "docs",
        path: "",
        previewPath: "photo.png",
        previewMode: "side",
      });
    },
  );

  it("collapses the expanded preview to the side panel from its X", async () => {
    const navigation = new MemoryNavigation({
      shareId: "docs",
      path: "",
      previewPath: "notes.txt",
    });
    render(<App api={fakeApi()} navigation={navigation} />);
    const panel = await screen.findByRole("complementary", {
      name: "notes.txt",
    });
    await screen.findByText("plain text");

    fireEvent.click(screen.getByRole("button", { name: "Expand preview" }));
    expect(
      await screen.findByRole("dialog", { name: "notes.txt" }),
    ).toBeVisible();
    expect(
      screen.queryByRole("button", { name: "Close preview of notes.txt" }),
    ).not.toBeInTheDocument();

    fireEvent.click(
      screen.getByRole("button", { name: "Exit expanded preview" }),
    );
    expect(navigation.visits.at(-1)).toEqual({
      shareId: "docs",
      path: "",
      previewPath: "notes.txt",
      previewMode: "side",
    });
    await waitFor(() =>
      expect(
        screen.queryByRole("dialog", { name: "notes.txt" }),
      ).not.toBeInTheDocument(),
    );
    // The same panel stays open on the same file, and focus returns to the
    // button that expanded it.
    expect(screen.getByRole("complementary", { name: "notes.txt" })).toBe(
      panel,
    );
    expect(screen.getByText("plain text")).toBeVisible();
    const expand = screen.getByRole("button", { name: "Expand preview" });
    await waitFor(() => expect(expand).toHaveFocus());

    fireEvent.click(
      screen.getByRole("button", { name: "Close preview of notes.txt" }),
    );
    expect(navigation.visits.at(-1)).toEqual({ shareId: "docs", path: "" });
    expect(
      screen.queryByRole("complementary", { name: "notes.txt" }),
    ).not.toBeInTheDocument();
  });

  it.each([
    {
      name: "a PDF",
      file: "report.pdf",
      document: {
        kind: "pdf" as const,
        source: "",
        mimeType: "application/pdf" as const,
        size: 5_000_000,
        truncated: false,
        openable: true,
      },
      openable: true,
    },
    {
      name: "text",
      file: "notes.txt",
      document: previewDocument("notes", { openable: true }),
      openable: true,
    },
    {
      name: "a document the server did not mark openable",
      file: "notes.txt",
      document: previewDocument("notes"),
      openable: false,
    },
  ])(
    "offers Open in new tab beside Download only for $name that is openable",
    async ({ file, document: preview, openable }) => {
      const navigation = new MemoryNavigation({
        shareId: "docs",
        path: "",
        previewPath: file,
      });
      render(
        <App
          api={fakeApi({ preview: vi.fn(async () => preview) })}
          navigation={navigation}
        />,
      );
      const panel = await screen.findByRole("complementary", { name: file });
      await within(panel).findByRole("link", { name: `Download ${file}` });
      await waitFor(() =>
        expect(
          within(panel).queryByText("Loading preview…"),
        ).not.toBeInTheDocument(),
      );
      const open = within(panel).queryByRole("link", {
        name: `Open ${file} in a new tab`,
      });
      if (!openable) {
        expect(open).not.toBeInTheDocument();
        return;
      }
      expect(open).toHaveAttribute(
        "href",
        `/api/v1/shares/docs/open?path=${file}`,
      );
      expect(open).toHaveAttribute("target", "_blank");
      expect(open).toHaveAttribute("rel", "noopener noreferrer");
      expect(open).toHaveAttribute("data-tooltip", `Open ${file} in a new tab`);
    },
  );

  it("renders a PDF's first page from the open route with Open and Download, never Edit", async () => {
    const navigation = new MemoryNavigation({
      shareId: "docs",
      path: "",
      previewPath: "report.pdf",
    });
    render(
      <App
        api={fakeApi({
          session: vi.fn(async () => ({
            ...session,
            shares: [
              { id: "docs", name: "Documents", access: "read-write" as const },
            ],
          })),
          preview: vi.fn(async () => ({
            kind: "pdf" as const,
            source: "",
            mimeType: "application/pdf" as const,
            size: 40_000_000,
            truncated: false,
            openable: true,
          })),
        })}
        navigation={navigation}
      />,
    );
    const panel = await screen.findByRole("complementary", {
      name: "report.pdf",
    });
    const pages = await within(panel).findByTestId("pdf-pages");
    // The same inline route as the toolbar link, with the revision parameter
    // that re-renders the page after the file changes.
    expect(pages).toHaveAttribute(
      "data-url",
      "/api/v1/shares/docs/open?path=report.pdf&v=0-0",
    );
    expect(pages).toHaveAttribute("data-filename", "report.pdf");
    expect(
      within(panel).getByRole("link", { name: "Download report.pdf" }),
    ).toHaveAttribute("href", "/api/v1/shares/docs/download?path=report.pdf");
    expect(
      within(panel).queryByText("File is too large to preview"),
    ).not.toBeInTheDocument();
    expect(
      within(panel).queryByRole("button", { name: "Edit report.pdf" }),
    ).not.toBeInTheDocument();
    expect(
      within(panel).getByRole("link", { name: "Open report.pdf in a new tab" }),
    ).toHaveAttribute("href", "/api/v1/shares/docs/open?path=report.pdf");
    expect(within(panel).getByLabelText("File details")).toHaveTextContent(
      "PDF",
    );

    // The side panel shows the first page; the expanded preview, every page.
    expect(pages).toHaveAttribute("data-expanded", "false");
    fireEvent.click(screen.getByRole("button", { name: "Expand preview" }));
    expect(await screen.findByTestId("pdf-pages")).toHaveAttribute(
      "data-expanded",
      "true",
    );
  });

  it.each([
    {
      kind: "audio" as const,
      file: "song.mp3",
      mimeType: "audio/mpeg" as const,
      tag: "AUDIO",
    },
    {
      kind: "video" as const,
      file: "clip.webm",
      mimeType: "video/webm" as const,
      tag: "VIDEO",
    },
  ])(
    "plays $kind natively from the inline route with metadata preload",
    async ({ kind, file, mimeType, tag }) => {
      const navigation = new MemoryNavigation({
        shareId: "docs",
        path: "",
        previewPath: file,
      });
      render(
        <App
          api={fakeApi({
            preview: vi.fn(async () => ({
              kind,
              source: "",
              mimeType,
              size: 50_000_000,
              truncated: false,
              openable: false,
            })),
          })}
          navigation={navigation}
        />,
      );
      const panel = await screen.findByRole("complementary", { name: file });
      const label = `${kind === "audio" ? "Audio" : "Video"} preview of ${file}`;
      const player = await within(panel).findByLabelText(label);
      expect(player.tagName).toBe(tag);
      expect(player).toHaveAttribute(
        "src",
        `/api/v1/shares/docs/open?path=${file}&v=0-0`,
      );
      expect(player).toHaveAttribute("controls");
      expect(player).toHaveAttribute("preload", "metadata");
      expect(player).not.toHaveAttribute("autoplay");
      expect(player.closest("figure")).toHaveTextContent(mimeType);
      // A media document cannot play under the sandboxed CSP as a top-level
      // tab, so the server does not mark media openable and there is no
      // toolbar action; Download stays.
      expect(
        within(panel).queryByRole("link", {
          name: `Open ${file} in a new tab`,
        }),
      ).not.toBeInTheDocument();
      expect(
        within(panel).getByRole("link", { name: `Download ${file}` }),
      ).toBeVisible();
      expect(
        within(panel).queryByRole("button", { name: `Edit ${file}` }),
      ).not.toBeInTheDocument();
    },
  );

  it("aborts stale previews and ignores a late session error from the old file", async () => {
    const requests = new Map<
      string,
      {
        signal: AbortSignal | undefined;
        resolve: (document: PreviewDocument) => void;
        reject: (error: unknown) => void;
      }
    >();
    const preview = vi.fn<ApiClient["preview"]>(
      (_shareId, path, signal) =>
        new Promise((resolve, reject) => {
          requests.set(path, { signal, resolve, reject });
        }),
    );
    const navigation = new MemoryNavigation({
      shareId: "docs",
      path: "",
      previewPath: "unsafe.md",
    });

    render(<App api={fakeApi({ preview })} navigation={navigation} />);
    await waitFor(() => expect(requests.has("unsafe.md")).toBe(true));
    navigation.restore({
      shareId: "docs",
      path: "",
      previewPath: "code.rs",
    });
    await waitFor(() => expect(requests.has("code.rs")).toBe(true));
    expect(requests.get("unsafe.md")?.signal?.aborted).toBe(true);

    requests.get("code.rs")!.resolve(previewDocument("new file"));
    expect(await screen.findByText("new file")).toBeVisible();
    requests
      .get("unsafe.md")!
      .reject(new ApiError("unauthorized", "late expiry", { status: 401 }));

    await waitFor(() =>
      expect(
        screen.queryByRole("heading", { name: "Sign in to Crabinet" }),
      ).not.toBeInTheDocument(),
    );
    expect(screen.getByText("new file")).toBeVisible();
  });

  it("returns to sign-in when the current preview reports session expiry", async () => {
    const api = fakeApi({
      preview: vi
        .fn()
        .mockRejectedValue(
          new ApiError("unauthorized", "expired", { status: 401 }),
        ),
    });
    render(
      <App
        api={api}
        navigation={
          new MemoryNavigation({
            shareId: "docs",
            path: "",
            previewPath: "code.rs",
          })
        }
      />,
    );

    expect(
      await screen.findByText(
        "Your session expired. Sign in again to continue.",
      ),
    ).toBeVisible();
  });

  it.each([
    ["preview_too_large", 413, "File is too large to preview"],
    ["binary_file", 415, "Binary preview is not supported"],
    ["invalid_utf8", 415, "Text encoding is not supported"],
    ["unsupported_entry", 415, "This item cannot be previewed"],
  ])("shows a specific safe error for %s", async (code, status, title) => {
    const api = fakeApi({
      preview: vi
        .fn()
        .mockRejectedValue(
          new ApiError("server", "sensitive backend detail", { code, status }),
        ),
    });
    render(
      <App
        api={api}
        navigation={
          new MemoryNavigation({
            shareId: "docs",
            path: "",
            previewPath: "code.rs",
          })
        }
      />,
    );

    expect(await screen.findByRole("alert")).toHaveTextContent(title);
    expect(
      screen.queryByText("sensitive backend detail"),
    ).not.toBeInTheDocument();
    expect(
      within(screen.getByRole("complementary", { name: "code.rs" })).getByRole(
        "link",
        { name: "Download code.rs" },
      ),
    ).toBeVisible();
  });

  it("announces empty and truncated previews without hiding the download path", async () => {
    const preview = vi
      .fn<ApiClient["preview"]>()
      .mockResolvedValueOnce(previewDocument(""))
      .mockResolvedValueOnce(headDocument("partial\n", 1, 5_000_000));
    const navigation = new MemoryNavigation({
      shareId: "docs",
      path: "",
      previewPath: "empty.txt",
    });
    render(<App api={fakeApi({ preview })} navigation={navigation} />);

    expect(await screen.findByText("This file is empty.")).toBeVisible();
    navigation.restore({
      shareId: "docs",
      path: "",
      previewPath: "partial.txt",
    });
    expect(
      await screen.findByText(
        "Showing the first 1 line (8 B) of 5.0 MB. Open in new tab or download for the full file.",
      ),
    ).toBeVisible();
    expect(
      screen.getByRole("link", { name: "Download partial.txt" }),
    ).toBeVisible();
  });
});

function headDocument(
  source: string,
  lines: number,
  size: number,
  overrides: Partial<PreviewDocument> = {},
): PreviewDocument {
  return {
    kind: "text",
    source,
    size,
    truncated: true,
    shownBytes: new TextEncoder().encode(source).byteLength,
    shownLines: lines,
    openable: true,
    ...overrides,
  };
}

function renderFile(document: PreviewDocument, name: string) {
  const navigation = new MemoryNavigation({
    shareId: "docs",
    path: "",
    previewPath: name,
  });
  render(
    <App
      api={fakeApi({ preview: vi.fn(async () => document) })}
      navigation={navigation}
    />,
  );
  return screen.findByRole("complementary", { name });
}

describe("head-only previews of large text files", () => {
  const notice = (lines: number, shown: string, total: string) =>
    `Showing the first ${lines} lines (${shown}) of ${total}. Open in new tab or download for the full file.`;

  it("shows the head of a large log with the notice, Open in new tab, and no Edit", async () => {
    const source = "2026-01-01 entry\n".repeat(1000);
    const panel = await renderFile(
      headDocument(source, 1000, 300_000),
      "server.log",
    );
    expect(
      await within(panel).findByText(notice(1000, "17.0 kB", "300.0 kB")),
    ).toBeVisible();
    expect(within(panel).getByLabelText("File source")).toHaveTextContent(
      "2026-01-01 entry",
    );
    expect(
      within(panel).getByRole("link", { name: "Open server.log in a new tab" }),
    ).toHaveAttribute("href", "/api/v1/shares/docs/open?path=server.log");
    expect(
      within(panel).queryByRole("button", { name: "Edit server.log" }),
    ).not.toBeInTheDocument();
  });

  it("renders the head of large Markdown with the notice", async () => {
    const source = "# Large guide\n\nIntro.\n";
    const panel = await renderFile(
      headDocument(source, 3, 2_000_000, {
        kind: "markdown_source",
        language: "markdown",
      }),
      "guide.md",
    );
    expect(
      await within(panel).findByRole("heading", { name: "Large guide" }),
    ).toBeVisible();
    expect(within(panel).getByText(notice(3, "22 B", "2.0 MB"))).toBeVisible();
  });

  it("shows only the source of large HTML above the render limit, never a rendered frame", async () => {
    const source = "<script>window.__large = true</script>\n<p>hi</p>\n";
    const panel = await renderFile(
      headDocument(source, 2, 3_000_000, {
        kind: "html_source",
        language: "html",
        renderable: false,
      }),
      "page.html",
    );
    expect(
      await within(panel).findByText(notice(2, "49 B", "3.0 MB")),
    ).toBeVisible();
    expect(within(panel).getByLabelText("File source")).toHaveTextContent(
      "<script>window.__large = true</script>",
    );
    expect(panel.querySelector("iframe")).toBeNull();
    expect(within(panel).queryByRole("tab")).not.toBeInTheDocument();
    expect(
      within(panel).queryByRole("link", {
        name: "Open rendered HTML in new tab",
      }),
    ).not.toBeInTheDocument();
  });

  it("shows the head of renderable large HTML as source with a link to the full-window viewer", async () => {
    const source = "<script>window.__large = true</script>\n<p>hi</p>\n";
    const panel = await renderFile(
      headDocument(source, 2, 3_000_000, {
        kind: "html_source",
        language: "html",
        renderable: true,
      }),
      "page.html",
    );
    expect(
      await within(panel).findByText(notice(2, "49 B", "3.0 MB")),
    ).toBeVisible();
    expect(within(panel).getByLabelText("File source")).toHaveTextContent(
      "<script>window.__large = true</script>",
    );
    // The panel never frames a head; the viewer renders the whole file.
    expect(panel.querySelector("iframe")).toBeNull();
    expect(within(panel).queryByRole("tab")).not.toBeInTheDocument();
    const viewer = within(panel).getByRole("link", {
      name: "Open rendered HTML in new tab",
    });
    expect(viewer).toHaveAttribute("href", "/docs/page.html?view=rendered");
    expect(viewer).toHaveAttribute("target", "_blank");
    expect(viewer).toHaveAttribute("rel", "noopener noreferrer");
    expect(
      within(panel).getByRole("button", {
        name: /Scripts, forms, navigation, storage, popups, and network requests are disabled/,
      }),
    ).toBeInTheDocument();
    expect(
      within(panel).queryByRole("button", { name: "Edit page.html" }),
    ).not.toBeInTheDocument();
  });

  it("does not frame an HTML file the server will not render", async () => {
    const navigation = new MemoryNavigation({
      shareId: "docs",
      path: "page.html",
      view: "rendered",
    });
    render(
      <App
        api={fakeApi({
          preview: vi.fn(async () =>
            headDocument("<p>x</p>\n", 1, 300_000_000, {
              kind: "html_source",
              language: "html",
              renderable: false,
            }),
          ),
        })}
        navigation={navigation}
      />,
    );
    expect(
      await screen.findByText("File is too large to render"),
    ).toBeVisible();
    expect(
      screen.getByText(/Only HTML files within the render limit are rendered/),
    ).toBeVisible();
    expect(document.querySelector("iframe")).toBeNull();
  });

  it("frames a large HTML file in the rendered viewer when the server renders it", async () => {
    const navigation = new MemoryNavigation({
      shareId: "docs",
      path: "page.html",
      view: "rendered",
    });
    render(
      <App
        api={fakeApi({
          preview: vi.fn(async () =>
            headDocument("<p>x</p>\n", 1, 3_000_000, {
              kind: "html_source",
              language: "html",
              renderable: true,
            }),
          ),
        })}
        navigation={navigation}
      />,
    );
    const frame = await screen.findByTitle(
      "Sandboxed HTML preview for page.html",
    );
    expect(frame).toHaveAttribute("sandbox", "");
    expect(frame).toHaveAttribute(
      "src",
      "/api/v1/shares/docs/preview/html/rendered?path=page.html",
    );
    expect(
      screen.queryByText("File is too large to render"),
    ).not.toBeInTheDocument();
  });
});

describe("SVG previews", () => {
  const source =
    "<svg xmlns='http://www.w3.org/2000/svg' onload='alert(1)'><script>alert(2)</script></svg>";
  const svgDocument: PreviewDocument = {
    kind: "svg",
    source,
    language: "xml",
    size: source.length,
    truncated: false,
    openable: true,
    thumbnailable: false,
  };

  it("shows the image from the SVG route with keyboard-operated Image and Source tabs", async () => {
    const panel = await renderFile(svgDocument, "logo.svg");
    const image = await within(panel).findByRole("img", {
      name: "Preview of logo.svg",
    });
    expect(image.tagName).toBe("IMG");
    expect(image).toHaveAttribute(
      "src",
      "/api/v1/shares/docs/preview/svg?path=logo.svg&v=0-0",
    );
    expect(
      panel.querySelector("iframe, object, embed, svg[onload]"),
    ).toBeNull();
    expect(
      within(panel).getByRole("link", { name: "Open logo.svg in a new tab" }),
    ).toHaveAttribute("href", "/api/v1/shares/docs/open?path=logo.svg");
    expect(within(panel).getByText("SVG image")).toBeVisible();

    const imageTab = within(panel).getByRole("tab", { name: "Image" });
    expect(imageTab).toHaveAttribute("aria-selected", "true");
    fireEvent.keyDown(imageTab, { key: "ArrowRight" });
    const sourceTab = within(panel).getByRole("tab", { name: "Source" });
    await waitFor(() =>
      expect(sourceTab).toHaveAttribute("aria-selected", "true"),
    );
    expect(within(panel).getByLabelText("File source")).toHaveTextContent(
      "<script>alert(2)</script>",
    );
    expect(
      within(panel).queryByRole("img", { name: "Preview of logo.svg" }),
    ).not.toBeInTheDocument();
    fireEvent.keyDown(sourceTab, { key: "Home" });
    await waitFor(() =>
      expect(within(panel).getByRole("tab", { name: "Image" })).toHaveAttribute(
        "aria-selected",
        "true",
      ),
    );
  });

  it("explains an SVG that cannot be drawn and keeps its source", async () => {
    const panel = await renderFile(svgDocument, "logo.svg");
    fireEvent.error(
      await within(panel).findByRole("img", { name: "Preview of logo.svg" }),
    );
    expect(await within(panel).findByRole("alert")).toHaveTextContent(
      "This SVG could not be drawn.",
    );
    fireEvent.click(within(panel).getByRole("tab", { name: "Source" }));
    expect(within(panel).getByLabelText("File source")).toBeVisible();
  });

  it("draws a large SVG whole from the SVG route and shows its head as source", async () => {
    const head = "<svg xmlns='http://www.w3.org/2000/svg'>\n<rect/>\n";
    const panel = await renderFile(
      headDocument(head, 2, 5_000_000, { kind: "svg", language: "xml" }),
      "map.svg",
    );
    expect(
      await within(panel).findByRole("img", { name: "Preview of map.svg" }),
    ).toHaveAttribute(
      "src",
      "/api/v1/shares/docs/preview/svg?path=map.svg&v=0-0",
    );
    expect(
      within(panel).queryByRole("button", { name: "Edit map.svg" }),
    ).not.toBeInTheDocument();
    fireEvent.click(within(panel).getByRole("tab", { name: "Source" }));
    expect(
      within(panel).getByText(
        "Showing the first 2 lines (49 B) of 5.0 MB. Open in new tab or download for the full file.",
      ),
    ).toBeVisible();
    expect(within(panel).getByLabelText("File source")).toHaveTextContent(
      "<rect/>",
    );
  });
});

describe("loading spinners", () => {
  const spinner = (panel: HTMLElement) =>
    within(panel).queryByRole("status", { name: "Loading preview" });

  it("shows a spinner over an image until it loads", async () => {
    const panel = await renderFile(
      {
        kind: "image",
        source: "",
        mimeType: "image/png",
        width: 2,
        height: 2,
        size: 100,
        truncated: false,
        openable: true,
        thumbnailable: false,
      },
      "pixel.png",
    );
    const image = await within(panel).findByRole("img", {
      name: "Preview of pixel.png",
    });
    expect(spinner(panel)).toBeInTheDocument();
    fireEvent.load(image);
    await waitFor(() => expect(spinner(panel)).not.toBeInTheDocument());
  });

  it("stops the spinner when an image fails", async () => {
    const panel = await renderFile(
      {
        kind: "image",
        source: "",
        mimeType: "image/avif",
        size: 100,
        truncated: false,
        openable: true,
        thumbnailable: false,
      },
      "photo.avif",
    );
    const image = await within(panel).findByRole("img", {
      name: "Preview of photo.avif",
    });
    expect(spinner(panel)).toBeInTheDocument();
    fireEvent.error(image);
    await waitFor(() => expect(spinner(panel)).not.toBeInTheDocument());
  });

  it.each([
    ["audio", "song.mp3", "audio/mpeg", "loadedMetadata"],
    ["video", "clip.mp4", "video/mp4", "loadedMetadata"],
    ["audio", "broken.mp3", "audio/mpeg", "error"],
  ] as const)(
    "shows a spinner over %s until %s",
    async (kind, name, mimeType, event) => {
      const panel = await renderFile(
        {
          kind,
          source: "",
          mimeType,
          size: 100,
          truncated: false,
          openable: false,
        },
        name,
      );
      const media = await within(panel).findByLabelText(
        `${kind === "audio" ? "Audio" : "Video"} preview of ${name}`,
      );
      expect(spinner(panel)).toBeInTheDocument();
      if (event === "error") fireEvent.error(media);
      else fireEvent.loadedMetadata(media);
      await waitFor(() => expect(spinner(panel)).not.toBeInTheDocument());
    },
  );
});

describe("image thumbnails", () => {
  const imageDocument: PreviewDocument = {
    kind: "image",
    source: "",
    mimeType: "image/jpeg",
    width: 6000,
    height: 4000,
    size: 20_000_000,
    truncated: false,
    openable: true,
    thumbnailable: true,
  };
  const rawDocument: PreviewDocument = {
    kind: "raw",
    source: "",
    size: 50_000_000,
    truncated: false,
    openable: false,
    thumbnailable: true,
  };
  const thumbnail = (name: string) =>
    `/api/v1/shares/docs/thumbnail?path=${name}&size=1600&v=0-0`;

  function renderPreview(document: PreviewDocument, name: string) {
    const navigation = new MemoryNavigation({
      shareId: "docs",
      path: "",
      previewPath: name,
    });
    render(
      <App
        api={fakeApi({ preview: vi.fn(async () => document) })}
        navigation={navigation}
      />,
    );
    return screen.findByRole("img", { name: `Preview of ${name}` });
  }

  function answerThumbnail(status: number, code: string) {
    const fetch = vi.fn<typeof globalThis.fetch>(async () =>
      Response.json({ code, message: "No thumbnail" }, { status }),
    );
    vi.stubGlobal("fetch", fetch);
    return fetch;
  }

  it("shows the server thumbnail and keeps the open and download actions", async () => {
    const image = await renderPreview(imageDocument, "photo.jpg");
    expect(image).toHaveAttribute("src", thumbnail("photo.jpg"));
    expect(
      screen.getByRole("link", { name: "Open photo.jpg in a new tab" }),
    ).toHaveAttribute("href", "/api/v1/shares/docs/open?path=photo.jpg");
    expect(
      screen.getByRole("link", { name: "Download photo.jpg" }),
    ).toBeVisible();
    expect(screen.getByText(/6000 × 4000/)).toBeVisible();
  });

  it("keeps the original for images the server does not thumbnail", async () => {
    const image = await renderPreview(
      { ...imageDocument, mimeType: "image/avif", thumbnailable: false },
      "photo.avif",
    );
    expect(image).toHaveAttribute(
      "src",
      "/api/v1/shares/docs/preview/image?path=photo.avif&v=0-0",
    );
  });

  it.each([
    ["image/heic", "photo.heic", "HEIC"],
    ["image/heif", "photo.heif", "HEIF"],
  ] as const)(
    "offers the download when the browser cannot decode %s",
    async (mimeType, name, format) => {
      const image = await renderPreview(
        { ...imageDocument, mimeType, thumbnailable: false },
        name,
      );
      expect(image).toHaveAttribute(
        "src",
        `/api/v1/shares/docs/preview/image?path=${name}&v=0-0`,
      );
      fireEvent.error(image);

      const alert = await screen.findByRole("alert");
      expect(alert).toHaveTextContent(
        `This browser can't display ${format} images. Download it to view.`,
      );
      expect(
        within(alert).getByRole("link", { name: "Download image" }),
      ).toHaveAttribute("href", `/api/v1/shares/docs/download?path=${name}`);
      expect(
        screen.queryByRole("img", { name: `Preview of ${name}` }),
      ).toBeNull();
    },
  );

  it("keeps the generic message when another original fails", async () => {
    const image = await renderPreview(
      { ...imageDocument, mimeType: "image/avif", thumbnailable: false },
      "photo.avif",
    );
    fireEvent.error(image);
    const alert = await screen.findByRole("alert");
    expect(alert).toHaveTextContent("could not be shown");
    expect(within(alert).queryByRole("link")).toBeNull();
  });

  it.each([
    [413, "thumbnail_too_large"],
    [415, "unsupported_entry"],
  ])(
    "falls back to the original image after a %i thumbnail",
    async (status, code) => {
      const fetch = answerThumbnail(status, code);
      const image = await renderPreview(imageDocument, "photo.jpg");
      fireEvent.error(image);
      await waitFor(() =>
        expect(
          screen.getByRole("img", { name: "Preview of photo.jpg" }),
        ).toHaveAttribute(
          "src",
          "/api/v1/shares/docs/preview/image?path=photo.jpg&v=0-0",
        ),
      );
      expect(fetch).toHaveBeenCalledWith(
        thumbnail("photo.jpg"),
        expect.anything(),
      );
    },
  );

  it("offers a retry while the server is busy", async () => {
    answerThumbnail(429, "busy");
    const image = await renderPreview(imageDocument, "photo.jpg");
    fireEvent.error(image);
    expect(await screen.findByText("Preview is busy")).toBeVisible();
    fireEvent.click(screen.getByRole("button", { name: "Try preview again" }));
    expect(
      await screen.findByRole("img", { name: "Preview of photo.jpg" }),
    ).toHaveAttribute("src", `${thumbnail("photo.jpg")}-1`);
  });

  it("shows RAW files only through their thumbnail", async () => {
    const image = await renderPreview(rawDocument, "camera.dng");
    expect(image).toHaveAttribute("src", thumbnail("camera.dng"));
    expect(
      screen.getByText("RAW image", { selector: "figcaption" }),
    ).toBeVisible();
    expect(
      screen.queryByRole("link", { name: "Open camera.dng in a new tab" }),
    ).not.toBeInTheDocument();
    expect(
      screen.getByRole("link", { name: "Download camera.dng" }),
    ).toBeVisible();
    expect(
      screen.queryByRole("button", { name: "Edit camera.dng" }),
    ).not.toBeInTheDocument();
  });

  it.each([
    [415, "unsupported_entry", "This RAW file has no embedded preview"],
    [413, "thumbnail_too_large", "The preview of this RAW file is too large"],
    [500, "internal", "The preview of this RAW file could not be shown"],
  ])("explains a %i RAW thumbnail failure", async (status, code, message) => {
    answerThumbnail(status, code);
    const image = await renderPreview(rawDocument, "camera.dng");
    fireEvent.error(image);
    const alert = await screen.findByRole("alert");
    expect(alert).toHaveTextContent(message);
    expect(alert).toHaveTextContent("Download the file to view it.");
    expect(
      screen.queryByRole("img", { name: "Preview of camera.dng" }),
    ).not.toBeInTheDocument();
  });
});

describe("media the browser cannot play", () => {
  const spinner = (panel: HTMLElement) =>
    within(panel).queryByRole("status", { name: "Loading preview" });
  const webm: PreviewDocument = {
    kind: "video",
    source: "",
    mimeType: "video/webm",
    codecs: "vp9, opus",
    size: 100,
    truncated: false,
    openable: false,
  };
  const download = "/api/v1/shares/docs/download?path=test-pattern.webm";

  function answerCanPlayType(answer: CanPlayTypeResult) {
    return vi
      .spyOn(HTMLMediaElement.prototype, "canPlayType")
      .mockReturnValue(answer);
  }

  afterEach(() => vi.restoreAllMocks());

  it("offers the download when canPlayType rules the codecs out", async () => {
    const canPlayType = answerCanPlayType("");
    const panel = await renderFile(webm, "test-pattern.webm");

    const alert = await within(panel).findByRole("alert");
    expect(alert).toHaveTextContent(
      "This browser can't play this WebM video (VP9/Opus). Download it to play it in another app.",
    );
    expect(
      within(alert).getByRole("link", { name: "Download video" }),
    ).toHaveAttribute("href", download);
    expect(
      within(panel).queryByLabelText("Video preview of test-pattern.webm"),
    ).toBeNull();
    expect(canPlayType).toHaveBeenCalledWith('video/webm; codecs="vp9, opus"');
  });

  it.each(["maybe", "probably"] as const)(
    "shows the player when canPlayType answers %s",
    async (answer) => {
      answerCanPlayType(answer);
      const panel = await renderFile(webm, "test-pattern.webm");
      const video = await within(panel).findByLabelText(
        "Video preview of test-pattern.webm",
      );
      expect(video).toHaveAttribute(
        "src",
        "/api/v1/shares/docs/open?path=test-pattern.webm&v=0-0",
      );
      expect(within(panel).getByText("video/webm · vp9, opus")).toBeVisible();
      expect(within(panel).queryByRole("alert")).toBeNull();
    },
  );

  it("does not ask without codecs, and falls back on a decode error", async () => {
    const canPlayType = answerCanPlayType("");
    const panel = await renderFile(
      {
        kind: "audio",
        source: "",
        mimeType: "audio/ogg",
        size: 100,
        truncated: false,
        openable: false,
      },
      "song.ogg",
    );
    const audio = await within(panel).findByLabelText(
      "Audio preview of song.ogg",
    );
    expect(canPlayType).not.toHaveBeenCalled();
    Object.defineProperty(audio, "error", { value: { code: 4 } });
    fireEvent.error(audio);

    const alert = await within(panel).findByRole("alert");
    expect(alert).toHaveTextContent(
      "This browser can't play this Ogg audio. Download it to play it in another app.",
    );
    expect(
      within(alert).getByRole("link", { name: "Download audio" }),
    ).toHaveAttribute("href", "/api/v1/shares/docs/download?path=song.ogg");
  });

  it("keeps the player after a network error, which says nothing about codecs", async () => {
    answerCanPlayType("probably");
    const panel = await renderFile(webm, "test-pattern.webm");
    const video = await within(panel).findByLabelText(
      "Video preview of test-pattern.webm",
    );
    Object.defineProperty(video, "error", { value: { code: 2 } });
    fireEvent.error(video);
    await waitFor(() => expect(spinner(panel)).not.toBeInTheDocument());
    expect(within(panel).queryByRole("alert")).toBeNull();
    expect(video).toBeInTheDocument();
  });
});
