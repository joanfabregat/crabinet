import { type JSX, type RefObject } from "preact";
import {
  useCallback,
  useEffect,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
} from "preact/hooks";
import {
  browserSupportsWebAuthn,
  startAuthentication,
} from "@simplewebauthn/browser";
import {
  Archive,
  ArchiveRestore,
  ArrowLeft,
  ChevronDown,
  Download,
  ExternalLink,
  EyeOff,
  FilePenLine,
  FolderDown,
  FolderInput,
  FolderOpen,
  FolderTree,
  Info,
  KeyRound,
  LogOut,
  Maximize2,
  Minimize2,
  Pencil,
  Search,
  Settings2,
  SunMoon,
  Trash2,
  Upload,
  X,
} from "lucide-preact";

import {
  accountChangedCode,
  ApiError,
  archiveUrl,
  createApiClient,
  withCsrfRetry,
  directoryEventsUrl,
  downloadUrl,
  htmlPreviewUrl,
  imagePreviewUrl,
  isStreamedPreviewKind,
  openUrl,
  renderedHtmlPreviewUrl,
  svgPreviewUrl,
  thumbnailStatus,
  thumbnailUrl,
  type ApiClient,
  type AuthMethods,
  type DirectoryEntry,
  type DirectoryPage,
  type DefaultFolder,
  type EntryMetadata,
  type ListedFolderSize,
  type PreviewDocument,
  type Session,
  type Share,
  type UserPreferences,
} from "./api";
import {
  archiveFormat,
  canCompressEntry,
  EntryActionButtons,
  Modal,
  OperationDialog,
  PermissionsDialog,
  UploadQueue,
  WriteToolbar,
  type EntryOperation,
  type UploadSelection,
} from "./operations";
import { EntryIcon } from "./file-icons";
import {
  FolderSizeValue,
  useFolderSizes,
  type FolderSizeState,
} from "./folder-sizes";
import { HighlightedCode } from "./highlighted-code";
import { LoadingSpinner } from "./loading-spinner";
import { PdfPages } from "./pdf-preview";
import { CopyPathButton } from "./copy-path-button";
import { MermaidDiagram } from "./mermaid-diagram";
import {
  browserNavigation,
  directoryUrl,
  oidcStartUrl,
  parentPath,
  previewRouteUrl,
  renderedHtmlViewUrl,
  type BrowserNavigation,
  type BrowserRoute,
} from "./navigation";
import { SafeMarkdown } from "./safe-markdown";
import { TooltipLayer } from "./tooltip-layer";
import { beginEntryDrag, ShareTree } from "./tree";
import { ToastProvider, useToast } from "./toast";
import {
  bulkPermanentDeleteMessage,
  bulkTrashMessage,
  deleteEntriesPermanently,
  isModifiedClick,
  moveEntriesToTrash,
  SelectionBar,
  useArchiveDownload,
  useEntrySelection,
  type TrashedEntry,
} from "./selection";
import { TrashView } from "./trash";
import { SearchPanel } from "./search";
import { isWebAuthnCancellation, PasskeySettings } from "./passkey-settings";
import {
  applyThemePreference,
  readLegacyThemePreference,
  saveThemePreference,
  subscribeThemePreference,
  type ThemePreference,
} from "./theme";

const defaultApi = createApiClient();
declare const __CRABINET_DEV_REVISION__: string | null;

// Before settings followed the account, this per-browser key held the
// hidden-files choice. It is read once to carry the choice over, then removed.
function legacyHiddenFilesKey(userId: string): string {
  return `crabinet.showHiddenFiles.${userId}`;
}

function readLegacyHiddenFiles(userId: string): string | null {
  try {
    return window.localStorage.getItem(legacyHiddenFilesKey(userId));
  } catch {
    return null;
  }
}

function removeLegacyHiddenFiles(userId: string): void {
  try {
    window.localStorage.removeItem(legacyHiddenFilesKey(userId));
  } catch {
    // Nothing to clean up when storage is blocked.
  }
}

/** The saved values of the settings named in `update`. */
function pickPreferences(
  preferences: UserPreferences,
  update: Partial<UserPreferences>,
): Partial<UserPreferences> {
  const picked: Partial<UserPreferences> = {};
  if (update.showHiddenFiles !== undefined) {
    picked.showHiddenFiles = preferences.showHiddenFiles;
  }
  if (update.theme !== undefined) picked.theme = preferences.theme;
  if (update.autosave !== undefined) picked.autosave = preferences.autosave;
  if (update.wrapLines !== undefined) picked.wrapLines = preferences.wrapLines;
  return picked;
}

type AuthState =
  | { status: "loading" }
  | { status: "error" }
  | { status: "guest"; reason?: "expired" | "signed_out" }
  | { status: "authenticated"; session: Session };

export interface AppProps {
  api?: ApiClient;
  navigation?: BrowserNavigation;
}

export function App({
  api = defaultApi,
  navigation = browserNavigation,
}: AppProps) {
  const [auth, setAuth] = useState<AuthState>({ status: "loading" });
  const [route, setRoute] = useState<BrowserRoute>(() => navigation.current());
  const [sessionRefreshKey, setSessionRefreshKey] = useState(0);
  const handleSessionExpired = useCallback(
    () => setAuth({ status: "guest", reason: "expired" }),
    [],
  );
  const handleSignedOut = useCallback(
    () => setAuth({ status: "guest", reason: "signed_out" }),
    [],
  );
  const handlePreferencesChanged = useCallback(
    (update: Partial<UserPreferences>) =>
      setAuth((current) =>
        current.status === "authenticated"
          ? {
              ...current,
              session: {
                ...current.session,
                preferences: { ...current.session.preferences, ...update },
              },
            }
          : current,
      ),
    [],
  );

  useEffect(() => navigation.subscribe(setRoute), [navigation]);

  useEffect(() => {
    const controller = new AbortController();

    api.session(controller.signal).then(
      (session) => setAuth({ status: "authenticated", session }),
      (error: unknown) => {
        if (isAborted(error)) return;
        setAuth(
          isUnauthorized(error) ? { status: "guest" } : { status: "error" },
        );
      },
    );

    return () => controller.abort();
  }, [api, sessionRefreshKey]);

  useEffect(() => {
    if (auth.status !== "authenticated" || auth.session.shares.length === 0)
      return;
    // Trash spans every share, so it needs no share of its own.
    if (route.view === "trash") return;
    const routeIsAllowed = auth.session.shares.some(
      (share) => share.id === route.shareId,
    );
    if (!routeIsAllowed) {
      const startFolder =
        route.shareId === null ? auth.session.defaultFolder : null;
      navigation.go(
        startFolder ?? { shareId: auth.session.shares[0]!.id, path: "" },
        { replace: true },
      );
    }
  }, [auth, navigation, route.shareId, route.view]);

  if (auth.status === "loading") return <LoadingScreen />;

  if (auth.status === "error") {
    return (
      <SessionErrorScreen
        onRetry={() => {
          setAuth({ status: "loading" });
          setSessionRefreshKey((value) => value + 1);
        }}
      />
    );
  }

  if (auth.status === "guest") {
    return (
      <LoginScreen
        api={api}
        route={route}
        reason={auth.reason}
        onAuthenticated={(session) =>
          setAuth({ status: "authenticated", session })
        }
      />
    );
  }

  return (
    <ToastProvider>
      <AuthenticatedShell
        api={api}
        navigation={navigation}
        route={route}
        session={auth.session}
        onSessionExpired={handleSessionExpired}
        onSignedOut={handleSignedOut}
        onDefaultFolderChanged={(folder) =>
          setAuth((current) =>
            current.status === "authenticated"
              ? {
                  ...current,
                  session: { ...current.session, defaultFolder: folder },
                }
              : current,
          )
        }
        onPreferencesChanged={handlePreferencesChanged}
        onSessionRefreshed={(session) =>
          setAuth((current) =>
            current.status === "authenticated" &&
            current.session.user.id === session.user.id
              ? { status: "authenticated", session }
              : current,
          )
        }
      />
    </ToastProvider>
  );
}

function AppHeader({ children }: { children?: preact.ComponentChildren }) {
  return (
    <header class="app-header">
      <a class="brand" href="/" aria-label="Crabinet home">
        <img class="brand-mark" src="/crabinet.png" alt="" />
        <span>Crabinet</span>
      </a>
      {children}
    </header>
  );
}

function LoadingScreen() {
  return (
    <div class="app-frame">
      <AppHeader />
      <main class="centered-panel" aria-busy="true">
        <p class="status-message" role="status">
          Loading your files…
        </p>
      </main>
    </div>
  );
}

function SessionErrorScreen({ onRetry }: { onRetry: () => void }) {
  return (
    <div class="app-frame">
      <AppHeader />
      <main class="centered-panel">
        <div class="empty-state" role="alert">
          <h1>Crabinet is unavailable</h1>
          <p>Check your connection and try again.</p>
          <Button onClick={onRetry}>Try again</Button>
        </div>
      </main>
    </div>
  );
}

interface LoginScreenProps {
  api: ApiClient;
  /** Where the user was, or the direct link they opened; sign-in returns there. */
  route: BrowserRoute;
  reason?: "expired" | "signed_out";
  onAuthenticated: (session: Session) => void;
}

function LoginScreen({
  api,
  route,
  reason,
  onAuthenticated,
}: LoginScreenProps) {
  const [pending, setPending] = useState(false);
  const [passkeyPending, setPasskeyPending] = useState(false);
  const [error, setError] = useState<string>();
  const [methods, setMethods] = useState<AuthMethods>();
  const [methodsError, setMethodsError] = useState(false);
  const oidcError = new URLSearchParams(window.location.search).get(
    "oidc_error",
  );

  useEffect(() => {
    const controller = new AbortController();
    api
      .authMethods(controller.signal)
      .then(setMethods, () => setMethodsError(true));
    return () => controller.abort();
  }, [api]);

  const signInWithPasskey = async () => {
    if (passkeyPending) return;
    setPasskeyPending(true);
    setError(undefined);
    try {
      const challenge = await api.startPasskeyLogin();
      const credential = await startAuthentication({
        optionsJSON: challenge.options.publicKey,
      });
      onAuthenticated(
        await api.finishPasskeyLogin(challenge.flowId, credential),
      );
    } catch (cause) {
      if (!isAborted(cause) && !isWebAuthnCancellation(cause)) {
        setError("Passkey sign-in failed. Check your account and try again.");
      }
    } finally {
      setPasskeyPending(false);
    }
  };

  const submit = async (event: JSX.TargetedSubmitEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (pending) return;

    const formElement = event.currentTarget;
    const form = new FormData(formElement);
    const username = String(form.get("username") ?? "");
    const password = String(form.get("password") ?? "");
    setPending(true);
    setError(undefined);

    try {
      const session = await api.login({ username, password });
      formElement.reset();
      onAuthenticated(session);
    } catch (cause) {
      if (!isAborted(cause)) {
        setError("Sign-in failed. Check your credentials and try again.");
      }
    } finally {
      setPending(false);
    }
  };

  return (
    <div class="app-frame">
      <AppHeader />
      <main class="login-layout">
        <section class="login-card" aria-labelledby="login-title">
          <p class="eyebrow">Private workspace</p>
          <h1 id="login-title">Sign in to Crabinet</h1>
          <p class="muted">
            Browse the folders that have been shared with you.
          </p>
          {reason === "expired" && (
            <Notice tone="warning">
              Your session expired. Sign in again to continue.
            </Notice>
          )}
          {reason === "signed_out" && (
            <Notice tone="warning">You have signed out of Crabinet.</Notice>
          )}
          {error && <Notice tone="danger">{error}</Notice>}
          {oidcError === "unrecognized" && (
            <Notice tone="danger">
              This identity is not authorized for Crabinet. Contact an
              administrator if you need access.
            </Notice>
          )}
          {oidcError === "provider_logout_unavailable" && (
            <Notice tone="warning">
              Crabinet ended this sign-in attempt, but the identity provider
              does not offer sign-out here. Sign out at the provider before
              trying another account.
            </Notice>
          )}
          {oidcError === "unrecognized" && (
            <a
              class="button button-secondary"
              href="/api/v1/auth/oidc/disconnect"
            >
              Disconnect
            </a>
          )}
          {methodsError && (
            <Notice tone="danger">
              Sign-in options could not be loaded. Refresh to try again.
            </Notice>
          )}
          {methods?.oidcEnabled && (
            <a class="google-signin" href={oidcStartUrl(route)}>
              <img src="/google-g.png" width="20" height="20" alt="" />
              <span>Sign in with Google</span>
            </a>
          )}
          {methods?.oidcEnabled && methods.passkeyEnabled && (
            <p class="login-divider">or sign in with a passkey</p>
          )}
          {methods?.passkeyEnabled && (
            <div class="login-form">
              <Button
                type="button"
                onClick={() => void signInWithPasskey()}
                busy={passkeyPending}
                disabled={!browserSupportsWebAuthn()}
              >
                {passkeyPending ? "Signing in…" : "Sign in with a passkey"}
              </Button>
              {!browserSupportsWebAuthn() && (
                <p class="muted">This browser does not support passkeys.</p>
              )}
            </div>
          )}
          {methods?.passwordEnabled && methods.passkeyEnabled && (
            <p class="login-divider">or sign in with a password</p>
          )}
          {methods?.passwordEnabled &&
            methods.oidcEnabled &&
            !methods.passkeyEnabled && (
              <p class="login-divider">or sign in with a password</p>
            )}
          {methods?.passwordEnabled && (
            <form class="login-form" onSubmit={submit}>
              <label for="username">Email or username</label>
              <input
                id="username"
                name="username"
                type="text"
                autocomplete="username"
                autocapitalize="none"
                required
                disabled={pending}
              />
              <label for="password">Password</label>
              <input
                id="password"
                name="password"
                type="password"
                autocomplete="current-password"
                required
                disabled={pending}
              />
              <Button type="submit" busy={pending}>
                {pending ? "Signing in…" : "Sign in"}
              </Button>
            </form>
          )}
        </section>
      </main>
    </div>
  );
}

interface AuthenticatedShellProps {
  api: ApiClient;
  navigation: BrowserNavigation;
  route: BrowserRoute;
  session: Session;
  onSessionExpired: () => void;
  onSignedOut: () => void;
  onDefaultFolderChanged: (folder: DefaultFolder | null) => void;
  /** Merges display settings into the session without saving them. */
  onPreferencesChanged: (update: Partial<UserPreferences>) => void;
  onSessionRefreshed: (session: Session) => void;
}

function AuthenticatedShell({
  api,
  navigation,
  route,
  session,
  onSessionExpired,
  onSignedOut,
  onDefaultFolderChanged,
  onPreferencesChanged,
  onSessionRefreshed,
}: AuthenticatedShellProps) {
  const [signingOut, setSigningOut] = useState(false);
  const [logoutError, setLogoutError] = useState<string>();
  const [settingsOpen, setSettingsOpen] = useState(false);
  const [uploadSelections, setUploadSelections] = useState<UploadSelection[]>(
    [],
  );
  const enqueueUploads = useCallback((selection: UploadSelection) => {
    setUploadSelections((current) => [...current, selection]);
  }, []);
  const [uploadRevision, setUploadRevision] = useState(0);
  const consumeUploadSelection = useCallback((id: string) => {
    setUploadSelections((current) =>
      current.filter((selection) => selection.id !== id),
    );
  }, []);
  const [savingPreferences, setSavingPreferences] = useState(false);
  const [passkeyBusy, setPasskeyBusy] = useState(false);
  const [passkeysVisible, setPasskeysVisible] = useState(false);
  const showToast = useToast();
  const [preferencesError, setPreferencesError] = useState<string>();
  const {
    showHiddenFiles,
    theme: themePreference,
    autosave,
    wrapLines,
  } = session.preferences;
  const legacyCheckedUser = useRef<string>();
  const carryingTheme = useRef<ThemePreference>();
  // Trash opened from a link has no share; the folder tree then starts from
  // the first one.
  const selectedShare =
    session.shares.find((share) => share.id === route.shareId) ??
    (route.view === "trash" ? session.shares[0] : undefined);
  const defaultFolder = session.defaultFolder ?? null;
  const defaultShare = session.shares.find(
    (share) => share.id === defaultFolder?.shareId,
  );
  // A saved folder whose share is no longer listed, or a nested folder, has
  // no selectable option; show it as a disabled "Current" entry instead of
  // letting the select fall back to a misleading "First shared folder".
  const showCurrentStartFolder = Boolean(
    defaultFolder && (defaultFolder.path || !defaultShare),
  );
  const startFolderValue = defaultFolder
    ? showCurrentStartFolder
      ? "/"
      : defaultFolder.shareId
    : "";

  /**
   * Applies `update` at once and saves it to the account. A failed save of a
   * Settings change is reverted and reported; a failed carry-over of an
   * earlier browser-only choice (`carryOver`) stays applied and is retried on
   * the next visit.
   */
  const savePreferences = async (
    update: Partial<UserPreferences>,
    { carryOver = false } = {},
  ): Promise<boolean> => {
    const previous = pickPreferences(session.preferences, update);
    onPreferencesChanged(update);
    if (!carryOver) setPreferencesError(undefined);
    try {
      const saved = await withCsrfRetry(
        api,
        session.csrfToken,
        session.user.id,
        onSessionRefreshed,
        (token) => api.updatePreferences(update, token),
      );
      // Only the fields sent here: another change may still be in flight.
      onPreferencesChanged(pickPreferences(saved, update));
      if (!carryOver) {
        showToast(
          update.theme !== undefined
            ? "Appearance saved."
            : update.autosave !== undefined
              ? update.autosave
                ? "The editor now opens with autosave on."
                : "The editor now opens with autosave off."
              : update.wrapLines !== undefined
                ? update.wrapLines
                  ? "The editor now opens with long lines wrapped."
                  : "The editor now opens with long lines unwrapped."
                : update.showHiddenFiles
                  ? "Hidden files are now shown."
                  : "Hidden files are now hidden.",
        );
      }
      return true;
    } catch (error) {
      if (carryOver) return false;
      onPreferencesChanged(previous);
      if (isUnauthorized(error)) {
        onSessionExpired();
      } else if (
        error instanceof ApiError &&
        error.code === accountChangedCode
      ) {
        setPreferencesError(
          "A different account is now signed in. Reload the page to continue.",
        );
      } else {
        setPreferencesError(
          update.theme !== undefined
            ? "Could not save your appearance choice. Try again."
            : update.autosave !== undefined
              ? "Could not save your autosave choice. Try again."
              : update.wrapLines !== undefined
                ? "Could not save your line wrapping choice. Try again."
                : "Could not save your hidden files choice. Try again.",
        );
      }
      return false;
    }
  };

  useEffect(() => {
    let carryOver: Partial<UserPreferences> | undefined;
    if (legacyCheckedUser.current !== session.user.id) {
      legacyCheckedUser.current = session.user.id;
      carryOver = {};
      const legacyHidden = readLegacyHiddenFiles(session.user.id);
      if (legacyHidden === "true" && !session.preferences.showHiddenFiles) {
        carryOver.showHiddenFiles = true;
      } else if (legacyHidden !== null) {
        removeLegacyHiddenFiles(session.user.id);
      }
      const legacyTheme = readLegacyThemePreference();
      if (legacyTheme && session.preferences.theme === "system") {
        carryOver.theme = legacyTheme;
        carryingTheme.current = legacyTheme;
      }
    }
    // Until the account has an earlier browser-only theme, leave that copy
    // unmarked so a failed carry-over is retried on the next visit.
    if (carryingTheme.current === undefined) {
      saveThemePreference(themePreference);
    } else {
      applyThemePreference(themePreference);
    }
    if (carryOver && Object.keys(carryOver).length > 0) {
      const update = carryOver;
      void savePreferences(update, { carryOver: true }).then((saved) => {
        if (!saved) return;
        if (update.showHiddenFiles !== undefined) {
          removeLegacyHiddenFiles(session.user.id);
        }
        if (update.theme !== undefined && carryingTheme.current) {
          carryingTheme.current = undefined;
          saveThemePreference(update.theme);
        }
      });
    }
    // savePreferences reads the current session; rerunning on its identity
    // would repeat the carry-over check on every render.
  }, [session.user.id, themePreference]);

  // Another tab saved a new theme and updated the shared copy.
  useEffect(
    () => subscribeThemePreference((theme) => onPreferencesChanged({ theme })),
    [onPreferencesChanged],
  );

  const updateThemePreference = (value: ThemePreference) => {
    // A choice made here replaces any earlier browser-only theme.
    carryingTheme.current = undefined;
    void savePreferences({ theme: value });
  };

  const updateShowHiddenFiles = (value: boolean) => {
    void savePreferences({ showHiddenFiles: value });
  };

  const updateWrapLines = (value: boolean) => {
    void savePreferences({ wrapLines: value });
  };

  const updateAutosave = (value: boolean) => {
    void savePreferences({ autosave: value });
  };

  const saveDefaultFolder = async (folder: DefaultFolder | null) => {
    setSavingPreferences(true);
    setPreferencesError(undefined);
    try {
      const saved = await withCsrfRetry(
        api,
        session.csrfToken,
        session.user.id,
        onSessionRefreshed,
        (token) => api.updateDefaultFolder(folder, token),
      );
      onDefaultFolderChanged(saved);
      showToast("Start folder saved.");
    } catch (error) {
      if (isUnauthorized(error)) {
        onSessionExpired();
      } else if (
        error instanceof ApiError &&
        error.code === accountChangedCode
      ) {
        setPreferencesError(
          "A different account is now signed in. Reload the page to continue.",
        );
      } else {
        setPreferencesError("Could not save your start folder. Try again.");
      }
    } finally {
      setSavingPreferences(false);
    }
  };

  const logout = async () => {
    setSigningOut(true);
    setLogoutError(undefined);
    try {
      await api.logout(session.csrfToken);
      onSignedOut();
    } catch (error) {
      if (isUnauthorized(error)) {
        onSignedOut();
      } else if (!isAborted(error)) {
        setLogoutError(
          "Could not sign out. Check your connection and try again.",
        );
      }
    } finally {
      setSigningOut(false);
    }
  };

  if (route.view === "rendered" && selectedShare) {
    return (
      <RenderedHtmlView
        key={`${selectedShare.id}:${route.path}`}
        api={api}
        navigation={navigation}
        shareId={selectedShare.id}
        path={route.path}
        onSessionExpired={onSessionExpired}
      />
    );
  }

  const layout = (
    searchControls?: preact.ComponentChildren,
    searchResults?: preact.ComponentChildren,
  ) => (
    <div class="app-frame app-shell">
      {import.meta.env.DEV && (
        <div class="development-banner" role="status">
          Development preview · revision{" "}
          {__CRABINET_DEV_REVISION__ ?? "working tree"} · live HMR
        </div>
      )}
      <AppHeader>
        {searchControls && <div class="header-search">{searchControls}</div>}
        <div class="account-actions">
          <span class="account-name">{session.user.displayName}</span>
          {session.user.pictureUrl && (
            <img
              class="account-avatar"
              src={session.user.pictureUrl}
              alt={`Profile image for ${session.user.displayName}`}
              referrerPolicy="no-referrer"
              width="32"
              height="32"
            />
          )}
          <TooltipButton
            label="Settings"
            aria-haspopup="dialog"
            onClick={() => setSettingsOpen(true)}
          >
            <Settings2 size={19} aria-hidden="true" />
          </TooltipButton>
          <TooltipButton
            label={signingOut ? "Signing out…" : "Sign out"}
            disabled={signingOut}
            aria-busy={signingOut || undefined}
            onClick={logout}
          >
            <LogOut size={19} aria-hidden="true" />
          </TooltipButton>
        </div>
      </AppHeader>
      {settingsOpen && (
        <Modal
          title="Settings"
          onClose={() => setSettingsOpen(false)}
          busy={savingPreferences || passkeyBusy}
          className="settings-dialog"
        >
          <SettingsLayout
            sections={[
              { id: "start-folder", label: "Start folder", icon: FolderOpen },
              { id: "files", label: "Files", icon: EyeOff },
              { id: "appearance", label: "Appearance", icon: SunMoon },
              ...(passkeysVisible
                ? [{ id: "passkeys", label: "Passkeys", icon: KeyRound }]
                : []),
            ]}
          >
            {(section) => (
              <>
                {preferencesError && (
                  <Notice tone="danger">{preferencesError}</Notice>
                )}
                <div
                  class="settings-content"
                  hidden={section !== "start-folder"}
                >
                  <h3>Start folder</h3>
                  <label for="start-folder">Folder to open after sign-in</label>
                  <div class="select-field">
                    <select
                      id="start-folder"
                      value={startFolderValue}
                      disabled={savingPreferences}
                      onChange={(event) => {
                        const shareId = event.currentTarget.value;
                        if (shareId === "/") return;
                        void saveDefaultFolder(
                          shareId ? { shareId, path: "" } : null,
                        );
                      }}
                    >
                      <option value="">First shared folder</option>
                      {showCurrentStartFolder && (
                        <option value="/" disabled>
                          {defaultShare
                            ? `Current: ${defaultShare.name} / ${defaultFolder?.path}`
                            : "Current: a folder you can no longer access"}
                        </option>
                      )}
                      {session.shares.map((share) => (
                        <option key={share.id} value={share.id}>
                          {share.name}
                        </option>
                      ))}
                    </select>
                    <ChevronDown size={18} aria-hidden="true" />
                  </div>
                  <p class="muted">
                    This choice follows your account across devices.
                  </p>
                </div>
                <div class="settings-content" hidden={section !== "files"}>
                  <h3>Files</h3>
                  <div class="settings-toggles">
                    <label class="settings-toggle">
                      <input
                        type="checkbox"
                        checked={showHiddenFiles}
                        onChange={(event) =>
                          updateShowHiddenFiles(event.currentTarget.checked)
                        }
                      />
                      Show hidden files
                    </label>
                    <label class="settings-toggle">
                      <input
                        type="checkbox"
                        checked={autosave}
                        onChange={(event) =>
                          updateAutosave(event.currentTarget.checked)
                        }
                      />
                      Autosave in the text editor
                    </label>
                    <label class="settings-toggle">
                      <input
                        type="checkbox"
                        checked={wrapLines}
                        onChange={(event) =>
                          updateWrapLines(event.currentTarget.checked)
                        }
                      />
                      Wrap long lines in the text editor
                    </label>
                  </div>
                  <p class="muted">
                    These settings follow your account across devices. You can
                    change autosave and line wrapping in the editor for one
                    file.
                  </p>
                </div>
                <div class="settings-content" hidden={section !== "appearance"}>
                  <h3>Appearance</h3>
                  <label for="theme-preference">Theme</label>
                  <div class="select-field">
                    <select
                      id="theme-preference"
                      value={themePreference}
                      onChange={(event) =>
                        updateThemePreference(
                          event.currentTarget.value as ThemePreference,
                        )
                      }
                    >
                      <option value="system">Match system</option>
                      <option value="light">Light</option>
                      <option value="dark">Dark</option>
                    </select>
                    <ChevronDown size={18} aria-hidden="true" />
                  </div>
                  <p class="muted">
                    This setting follows your account across devices.
                  </p>
                </div>
                {/* Stays mounted, so it can report whether passkeys are on. */}
                <div class="settings-content" hidden={section !== "passkeys"}>
                  <PasskeySettings
                    api={api}
                    csrfToken={session.csrfToken}
                    userId={session.user.id}
                    onSessionExpired={onSessionExpired}
                    onSessionRefreshed={onSessionRefreshed}
                    onBusyChange={setPasskeyBusy}
                    onVisibleChange={setPasskeysVisible}
                  />
                </div>
              </>
            )}
          </SettingsLayout>
        </Modal>
      )}
      {logoutError && (
        <div class="global-notice">
          <Notice tone="danger">{logoutError}</Notice>
        </div>
      )}
      <main class="browser-layout">
        {session.shares.length === 0 ? (
          <EmptyState
            title="No shared folders"
            detail="An administrator has not shared any folders with this account."
          />
        ) : selectedShare ? (
          <DirectoryBrowser
            searchResults={searchResults}
            api={api}
            csrfToken={session.csrfToken}
            navigation={navigation}
            route={route}
            share={selectedShare}
            shares={session.shares}
            userId={session.user.id}
            showHiddenFiles={showHiddenFiles}
            autosave={autosave}
            wrapLines={wrapLines}
            folderSizes={session.folderSizes === true}
            showUnixMetadata={session.showUnixMetadata !== false}
            onUpload={enqueueUploads}
            uploadRevision={uploadRevision}
            onSessionExpired={onSessionExpired}
            onSessionRefreshed={onSessionRefreshed}
          />
        ) : (
          <p role="status">Opening a shared folder…</p>
        )}
        <TooltipLayer />
      </main>
      {session.version && (
        <footer class="app-footer">Crabinet {session.version}</footer>
      )}
    </div>
  );
  const browser =
    selectedShare &&
    route.view !== "trash" &&
    (selectedShare.searchEnabled !== false ||
      route.searchQuery !== undefined) ? (
      <SearchPanel
        api={api}
        route={route}
        navigation={navigation}
        shares={session.shares}
        hidden={showHiddenFiles}
        onSessionExpired={onSessionExpired}
        renderLayout={layout}
      />
    ) : (
      layout()
    );
  return (
    <>
      {browser}
      <UploadQueue
        api={api}
        csrfToken={session.csrfToken}
        selections={uploadSelections}
        onSelectionConsumed={consumeUploadSelection}
        onChanged={() => setUploadRevision((current) => current + 1)}
        onSessionExpired={onSessionExpired}
      />
    </>
  );
}

interface DirectoryBrowserProps {
  onUpload: (selection: UploadSelection) => void;
  uploadRevision: number;
  searchResults?: preact.ComponentChildren;
  api: ApiClient;
  csrfToken: string;
  navigation: BrowserNavigation;
  route: BrowserRoute;
  share: Share;
  shares: Share[];
  userId: string;
  showHiddenFiles: boolean;
  /** The account's autosave choice, which the editor starts from. */
  autosave: boolean;
  /** The account's line wrapping choice, which the editor starts from. */
  wrapLines: boolean;
  /** Whether the server computes folder sizes for the Size column. */
  folderSizes: boolean;
  showUnixMetadata: boolean;
  onSessionExpired: () => void;
  onSessionRefreshed: (session: Session) => void;
}

function DirectoryBrowser({
  onUpload,
  uploadRevision,
  searchResults,
  api,
  csrfToken,
  navigation,
  route,
  share,
  shares,
  userId,
  showHiddenFiles,
  autosave,
  wrapLines,
  folderSizes: folderSizesEnabled,
  showUnixMetadata,
  onSessionExpired,
  onSessionRefreshed,
}: DirectoryBrowserProps) {
  const [page, setPage] = useState<DirectoryPage>();
  const [loading, setLoading] = useState(true);
  const [loadingMore, setLoadingMore] = useState(false);
  const [error, setError] = useState<ApiError>();
  const [refreshKey, setRefreshKey] = useState(0);
  // Counts first pages as they arrive, so folder sizes are asked for again
  // only once a reload has listed the sizes still cached.
  const [listingRevision, setListingRevision] = useState(0);
  const [operation, setOperation] = useState<EntryOperation>();
  const [fileDragActive, setFileDragActive] = useState(false);
  const [previewOperationError, setPreviewOperationError] = useState<string>();
  const [deleteError, setDeleteError] = useState<string>();
  const [pendingDelete, setPendingDelete] = useState<{
    entry: DirectoryEntry;
    path: string;
  }>();
  const [deletingPath, setDeletingPath] = useState<string>();
  const showToast = useToast();
  // On narrow screens the tree lives in a drawer opened from "Folders".
  const [treeOpen, setTreeOpen] = useState(false);
  const treeToggleRef = useRef<HTMLButtonElement>(null);
  const treeDrawerRef = useRef<HTMLDivElement>(null);
  const loadMoreController = useRef<AbortController>();
  const previewOperationController = useRef<AbortController>();
  const headingRef = useRef<HTMLHeadingElement>(null);
  const previewTriggerRef = useRef<HTMLAnchorElement>();
  const operationLocation = useRef(`${share.id}\u0000${route.path}`);
  const focusedLocation = useRef<string>();
  const shownListing = useRef<string>();
  const activePreview = useRef(route.previewPath);
  activePreview.current = route.previewPath;
  const writable = share.access === "read-write";
  const visibleEntries =
    page?.entries.filter(
      (entry) =>
        entry.name !== ".crabinet" &&
        (showHiddenFiles || !entry.name.startsWith(".")),
    ) ?? [];
  const entryListRef = useRef<HTMLDivElement>(null);
  // Sizes the server already had cached come with the listing. A page left
  // from the previous folder, for the render before it is cleared, lends
  // none.
  const listedFolderSizes = useMemo(() => {
    const sizes = new Map<string, ListedFolderSize>();
    if (page?.shareId !== share.id || page.path !== route.path) return sizes;
    for (const entry of page.entries) {
      if (entry.folderSize) sizes.set(entry.name, entry.folderSize);
    }
    return sizes;
  }, [page, route.path, share.id]);
  const folderSizes = useFolderSizes({
    api,
    shareId: share.id,
    path: route.path,
    folders: visibleEntries
      .filter((entry) => entry.kind === "directory")
      .map((entry) => entry.name),
    listed: listedFolderSizes,
    enabled: folderSizesEnabled && route.view !== "trash",
    revision: listingRevision,
    container: entryListRef,
    onSessionExpired,
  });

  const selectionLocation = `${share.id}\u0000${route.path}\u0000${showHiddenFiles}`;
  const {
    selection,
    toggle: toggleSelected,
    toggleAll: toggleAllSelected,
    deselect,
    clear: clearSelection,
  } = useEntrySelection(
    visibleEntries.map((entry) => entry.name),
    selectionLocation,
  );
  const selectedEntries = visibleEntries.filter((entry) =>
    selection.names.has(entry.name),
  );
  const selecting = selectedEntries.length > 0;
  // The preview's opening, closing, and full-screen mode change the heading's
  // width, so they re-measure at once instead of waiting for the observer.
  const [headingRowRef, headingActionsCompact] = useCompactHeadingActions(
    `${writable}\0${share.id}\0${route.path}\0${route.previewPath ?? ""}\0${route.previewMode ?? ""}`,
  );
  const archive = useArchiveDownload(api, share.id, onSessionExpired);
  const [pendingBulkDelete, setPendingBulkDelete] =
    useState<Array<{ entry: DirectoryEntry; path: string }>>();
  const [bulkProgress, setBulkProgress] = useState<number>();
  const [deleteAction, setDeleteAction] = useState<"trash" | "permanent">();

  /** The validator of an entry that is still of the listed kind. */
  const currentEtag = async (entry: DirectoryEntry, path: string) => {
    const metadata = await api.metadata(share.id, path);
    if (metadata.kind !== entry.kind)
      throw new ApiError("conflict", "The item changed");
    return metadata.etag;
  };

  /** Moves one entry to Trash if it is still of the listed kind. */
  const trashOne = async (entry: DirectoryEntry, path: string) => {
    const etag = await currentEtag(entry, path);
    const result = await withCsrfRetry(
      api,
      csrfToken,
      userId,
      onSessionRefreshed,
      (token) => api.deleteEntry(share.id, path, etag, token),
    );
    return result.trashId;
  };

  /** Deletes one entry permanently and reports whether removal finished. */
  const deleteOnePermanently = async (entry: DirectoryEntry, path: string) => {
    const etag = await currentEtag(entry, path);
    const result = await withCsrfRetry(
      api,
      csrfToken,
      userId,
      onSessionRefreshed,
      (token) => api.deleteEntryPermanently(share.id, path, etag, token),
    );
    return result.complete;
  };

  const deleteSelection = async (
    items: Array<{ entry: DirectoryEntry; path: string }>,
  ) => {
    if (bulkProgress !== undefined || !writable) return;
    const shareId = share.id;
    setDeleteAction("trash");
    setBulkProgress(0);
    const outcome = await moveEntriesToTrash(items, trashOne, setBulkProgress);
    setBulkProgress(undefined);
    setPendingBulkDelete(undefined);
    deselect(outcome.moved.map((moved) => moved.entry.name));
    if (outcome.sessionExpired) onSessionExpired();
    if (outcome.moved.length > 0 || outcome.failed.length > 0) {
      showToast(bulkTrashMessage(outcome, items.length), {
        tone:
          outcome.failed.length === 0
            ? "success"
            : outcome.moved.length === 0
              ? "error"
              : "warning",
        ...(outcome.moved.length > 0
          ? {
              action: {
                label: "Undo",
                onClick: () => void undoBulkDelete(shareId, outcome.moved),
              },
            }
          : {}),
      });
    }
    if (outcome.moved.some((moved) => moved.path === activePreview.current)) {
      navigation.go({ shareId, path: route.path }, { replace: true });
    }
    setRefreshKey((value) => value + 1);
  };

  const deleteSelectionPermanently = async (
    items: Array<{ entry: DirectoryEntry; path: string }>,
  ) => {
    if (bulkProgress !== undefined || !writable) return;
    const shareId = share.id;
    setDeleteAction("permanent");
    setBulkProgress(0);
    const outcome = await deleteEntriesPermanently(
      items,
      deleteOnePermanently,
      setBulkProgress,
    );
    setBulkProgress(undefined);
    setPendingBulkDelete(undefined);
    deselect(outcome.deleted.map((deleted) => deleted.entry.name));
    if (outcome.sessionExpired) onSessionExpired();
    if (outcome.deleted.length > 0 || outcome.failed.length > 0) {
      showToast(bulkPermanentDeleteMessage(outcome, items.length), {
        tone:
          outcome.failed.length === 0
            ? "success"
            : outcome.deleted.length === 0
              ? "error"
              : "warning",
      });
    }
    if (outcome.deleted.some(({ path }) => path === activePreview.current)) {
      navigation.go({ shareId, path: route.path }, { replace: true });
    }
    setRefreshKey((value) => value + 1);
  };

  const undoBulkDelete = async (shareId: string, moved: TrashedEntry[]) => {
    let restored = 0;
    for (const item of moved) {
      try {
        await withCsrfRetry(
          api,
          csrfToken,
          userId,
          onSessionRefreshed,
          (token) => api.restoreTrash(shareId, item.id, undefined, token),
        );
        restored += 1;
      } catch (cause) {
        if (isUnauthorized(cause)) {
          onSessionExpired();
          return;
        }
      }
    }
    const items = (count: number) =>
      `${count} ${count === 1 ? "item" : "items"}`;
    if (restored === moved.length) showToast(`Restored ${items(restored)}.`);
    else
      showToast(
        `Restored ${restored} of ${items(moved.length)}. Open Trash to restore the rest.`,
        { tone: "warning" },
      );
    setRefreshKey((value) => value + 1);
  };

  const deleteToTrash = async (entry: DirectoryEntry, path: string) => {
    if (deletingPath || !writable) return;
    setDeleteAction("trash");
    setDeletingPath(path);
    setDeleteError(undefined);
    try {
      const trashId = await trashOne(entry, path);
      setPendingDelete(undefined);
      const deleted = { shareId: share.id, id: trashId, entry, path };
      showToast(`Moved ${entry.name} to Trash.`, {
        action: { label: "Undo", onClick: () => void undoDelete(deleted) },
      });
      changed({ kind: "delete", entry, path });
    } catch (cause) {
      setPendingDelete(undefined);
      if (isUnauthorized(cause)) onSessionExpired();
      else
        setDeleteError(
          cause instanceof ApiError && cause.kind === "conflict"
            ? "This item changed. Reload the folder and try again."
            : "Could not move this item to Trash. Try again.",
        );
    } finally {
      setDeletingPath(undefined);
    }
  };

  const deletePermanently = async (entry: DirectoryEntry, path: string) => {
    if (deletingPath || !writable) return;
    setDeleteAction("permanent");
    setDeletingPath(path);
    setDeleteError(undefined);
    try {
      const complete = await deleteOnePermanently(entry, path);
      setPendingDelete(undefined);
      showToast(
        complete
          ? `Permanently deleted ${entry.name}.`
          : `Deleted ${entry.name}. Removal continues in the background.`,
      );
      changed({ kind: "delete", entry, path });
    } catch (cause) {
      setPendingDelete(undefined);
      if (isUnauthorized(cause)) onSessionExpired();
      else
        setDeleteError(
          cause instanceof ApiError && cause.kind === "conflict"
            ? "This item changed. Reload the folder and try again."
            : "Could not delete this item. Try again.",
        );
    } finally {
      setDeletingPath(undefined);
    }
  };

  const undoDelete = async (deleted: {
    shareId: string;
    id: string;
    entry: DirectoryEntry;
    path: string;
  }) => {
    try {
      await withCsrfRetry(api, csrfToken, userId, onSessionRefreshed, (token) =>
        api.restoreTrash(deleted.shareId, deleted.id, undefined, token),
      );
      // Undoing the restore moves it back without asking again: the
      // person already confirmed this deletion once.
      showToast(`Restored ${deleted.entry.name}.`, {
        action: {
          label: "Undo",
          onClick: () => void deleteToTrash(deleted.entry, deleted.path),
        },
      });
      setRefreshKey((value) => value + 1);
    } catch (cause) {
      if (isUnauthorized(cause)) onSessionExpired();
      else
        showToast("Could not undo. Open Trash to restore the item.", {
          tone: "error",
        });
    }
  };

  useEffect(() => {
    setTreeOpen(false);
  }, [route.path, route.previewPath, route.view, share.id]);

  useEffect(() => {
    if (!treeOpen) return;
    const drawer = treeDrawerRef.current;
    (
      drawer?.querySelector<HTMLElement>('[aria-current="page"]') ??
      drawer?.querySelector<HTMLElement>("a[href], button:not(:disabled)")
    )?.focus();
  }, [treeOpen]);

  useEffect(() => {
    // A history/share change invalidates every relative operation target.
    const nextLocation = `${share.id}\u0000${route.path}`;
    if (operationLocation.current !== nextLocation) {
      operationLocation.current = nextLocation;
      setOperation(undefined);
      setPendingDelete(undefined);
      setPendingBulkDelete(undefined);
    }
  }, [route.path, share.id]);

  useEffect(() => {
    setPreviewOperationError(undefined);
    return () => previewOperationController.current?.abort();
  }, [route.path, route.previewPath, share.id]);

  useEffect(() => {
    let internalDrag = false;
    const resetFileDrag = () => {
      setFileDragActive(false);
    };
    const hasFiles = (transfer: DataTransfer | null) =>
      Array.from(transfer?.types ?? []).some(
        (type) => type === "Files" || type === "application/x-moz-file",
      ) ||
      Array.from(transfer?.items ?? []).some((item) => item.kind === "file") ||
      (transfer?.files.length ?? 0) > 0;
    const dragStart = () => {
      internalDrag = true;
      resetFileDrag();
    };
    const dragEnter = (event: DragEvent) => {
      if (internalDrag) {
        if (hasFiles(event.dataTransfer)) {
          event.preventDefault();
          event.stopPropagation();
          if (event.dataTransfer) event.dataTransfer.dropEffect = "none";
        }
        return;
      }
      if (!hasFiles(event.dataTransfer)) return;
      event.preventDefault();
      event.stopPropagation();
      if (event.dataTransfer) {
        event.dataTransfer.dropEffect = writable ? "copy" : "none";
      }
      setFileDragActive(true);
    };
    const dragOver = (event: DragEvent) => {
      if (internalDrag) {
        if (hasFiles(event.dataTransfer)) {
          event.preventDefault();
          event.stopPropagation();
          if (event.dataTransfer) event.dataTransfer.dropEffect = "none";
        }
        return;
      }
      if (!hasFiles(event.dataTransfer)) return;
      event.preventDefault();
      event.stopPropagation();
      if (event.dataTransfer) {
        event.dataTransfer.dropEffect = writable ? "copy" : "none";
      }
      setFileDragActive(true);
    };
    const dragLeave = (event: DragEvent) => {
      const leftViewport =
        event.clientX <= 0 ||
        event.clientY <= 0 ||
        event.clientX >= window.innerWidth ||
        event.clientY >= window.innerHeight;
      if (event.relatedTarget === null && leftViewport) resetFileDrag();
    };
    const drop = (event: DragEvent) => {
      if (internalDrag) {
        if (hasFiles(event.dataTransfer)) {
          event.preventDefault();
          event.stopPropagation();
        }
        internalDrag = false;
        resetFileDrag();
        return;
      }
      if (!hasFiles(event.dataTransfer)) return;
      event.preventDefault();
      event.stopPropagation();
      const files = Array.from(event.dataTransfer?.files ?? []);
      resetFileDrag();
      if (writable && files.length > 0) {
        onUpload({
          id: crypto.randomUUID(),
          files,
          directory: route.path,
          shareId: share.id,
          shareName: share.name,
        });
      }
    };

    const dragEnd = () => {
      internalDrag = false;
      resetFileDrag();
    };
    window.addEventListener("dragstart", dragStart, true);
    window.addEventListener("dragenter", dragEnter, true);
    window.addEventListener("dragover", dragOver, true);
    window.addEventListener("dragleave", dragLeave, true);
    window.addEventListener("drop", drop, true);
    window.addEventListener("dragend", dragEnd, true);
    window.addEventListener("blur", dragEnd);
    return () => {
      window.removeEventListener("dragstart", dragStart, true);
      window.removeEventListener("dragenter", dragEnter, true);
      window.removeEventListener("dragover", dragOver, true);
      window.removeEventListener("dragleave", dragLeave, true);
      window.removeEventListener("drop", drop, true);
      window.removeEventListener("dragend", dragEnd, true);
      window.removeEventListener("blur", dragEnd);
      resetFileDrag();
    };
  }, [onUpload, route.path, share.id, share.name, writable]);

  useEffect(() => {
    if (route.view === "trash") return;
    const controller = new AbortController();
    const location = `${share.id}\u0000${route.path}`;
    const shouldFocusHeading = focusedLocation.current !== location;
    // A folder link focuses its heading once it is resolved and listed.
    if (!route.unresolved) focusedLocation.current = location;
    loadMoreController.current?.abort();
    // A change event reloads the listing already on screen. Keep it until the
    // new one arrives, so the rows are replaced in place instead of flashing
    // through the loading skeleton.
    const listing = `${location}\u0000${showHiddenFiles}`;
    if (shownListing.current !== listing) {
      shownListing.current = listing;
      setLoading(true);
      setPage(undefined);
    }
    setError(undefined);

    // A path read from a URL may name a file as well as a folder. Look it up
    // first, so a file link opens its folder and preview without asking for
    // a listing of the file itself.
    if (route.unresolved && route.path) {
      const fullScreen =
        route.previewMode === "full" ? { previewMode: "full" as const } : {};
      api.metadata(share.id, route.path, controller.signal).then(
        (entry) => {
          if (controller.signal.aborted) return;
          navigation.go(
            entry.kind === "file"
              ? {
                  shareId: share.id,
                  path: parentPath(route.path),
                  previewPath: route.path,
                  ...fullScreen,
                }
              : { shareId: share.id, path: route.path, ...fullScreen },
            { replace: true },
          );
        },
        (cause: unknown) => {
          if (controller.signal.aborted || isAborted(cause)) return;
          if (isUnauthorized(cause)) {
            onSessionExpired();
            return;
          }
          setError(asApiError(cause));
          setLoading(false);
        },
      );
      return () => {
        controller.abort();
        loadMoreController.current?.abort();
      };
    }

    api
      .directory(
        share.id,
        route.path,
        undefined,
        controller.signal,
        showHiddenFiles,
      )
      .then(
        (result) => {
          if (controller.signal.aborted) return;
          setPage(result);
          setListingRevision((value) => value + 1);
          setLoading(false);
          if (shouldFocusHeading) {
            requestAnimationFrame(() => {
              if (
                !document.activeElement?.closest(
                  ".search-controls, .search-filter-form",
                )
              ) {
                headingRef.current?.focus();
              }
            });
          }
        },
        (cause: unknown) => {
          if (controller.signal.aborted) return;
          if (isAborted(cause)) return;
          if (isUnauthorized(cause)) {
            onSessionExpired();
            return;
          }
          setPage(undefined);
          const error = asApiError(cause);
          // A link may end in a file name: open its folder and preview it.
          if (error.kind === "not-found" && route.path && !route.previewPath) {
            void api.metadata(share.id, route.path, controller.signal).then(
              (entry) => {
                if (controller.signal.aborted) return;
                if (entry?.kind !== "file") {
                  setError(error);
                  setLoading(false);
                  return;
                }
                navigation.go(
                  {
                    shareId: share.id,
                    path: parentPath(route.path),
                    previewPath: route.path,
                    ...(route.previewMode === "full"
                      ? { previewMode: "full" as const }
                      : {}),
                  },
                  { replace: true },
                );
              },
              () => {
                if (controller.signal.aborted) return;
                setError(error);
                setLoading(false);
              },
            );
            return;
          }
          setError(error);
          setLoading(false);
        },
      );

    return () => {
      controller.abort();
      loadMoreController.current?.abort();
    };
  }, [
    api,
    navigation,
    onSessionExpired,
    refreshKey,
    uploadRevision,
    route.path,
    route.unresolved,
    route.view,
    share.id,
    showHiddenFiles,
  ]);

  useEffect(() => {
    if (route.view === "trash" || route.unresolved) return;
    if (typeof EventSource === "undefined") return;
    const events = new EventSource(directoryEventsUrl(share.id, route.path));
    let debounce: number | undefined;
    let fallback: number | undefined;
    let fallbackDelay = 5_000;
    const invalidate = () => {
      window.clearTimeout(debounce);
      debounce = window.setTimeout(
        () => setRefreshKey((value) => value + 1),
        150,
      );
    };
    const clearFallback = () => window.clearTimeout(fallback);
    const scheduleFallback = () => {
      clearFallback();
      if (document.visibilityState !== "visible") return;
      fallback = window.setTimeout(() => {
        invalidate();
        fallbackDelay = Math.min(fallbackDelay * 2, 60_000);
        scheduleFallback();
      }, fallbackDelay);
    };
    const visibilityChanged = () => {
      if (document.visibilityState === "visible" && events.readyState !== 1) {
        scheduleFallback();
      } else if (document.visibilityState !== "visible") {
        clearFallback();
      }
    };
    events.onopen = () => {
      fallbackDelay = 5_000;
      clearFallback();
    };
    events.onerror = scheduleFallback;
    events.addEventListener("invalidate", invalidate);
    events.addEventListener("resync", invalidate);
    document.addEventListener("visibilitychange", visibilityChanged);
    return () => {
      window.clearTimeout(debounce);
      clearFallback();
      document.removeEventListener("visibilitychange", visibilityChanged);
      events.close();
    };
  }, [route.path, route.unresolved, route.view, share.id]);

  const loadMore = async () => {
    if (!page?.nextCursor || loadingMore) return;
    const controller = new AbortController();
    loadMoreController.current = controller;
    setLoadingMore(true);
    setError(undefined);
    try {
      const next = await api.directory(
        share.id,
        route.path,
        page.nextCursor,
        controller.signal,
        showHiddenFiles,
      );
      if (controller.signal.aborted) return;
      setPage((current) =>
        current
          ? {
              ...next,
              entries: mergeEntries(current.entries, next.entries),
            }
          : next,
      );
    } catch (cause) {
      if (isUnauthorized(cause)) {
        onSessionExpired();
      } else if (!isAborted(cause)) {
        setError(asApiError(cause));
      }
    } finally {
      setLoadingMore(false);
    }
  };

  const crumbs = breadcrumbItems(route.path);
  // Search results replace the folder view; the breadcrumb names their scope.
  const searching = route.searchQuery !== undefined;
  const searchScope = searching ? (route.searchScope ?? "share") : undefined;
  // A search of another share keeps this share as the route's; the breadcrumb
  // and the tree show the share being searched.
  const searchedShare =
    (route.searchShareId &&
      shares.find((candidate) => candidate.id === route.searchShareId)) ||
    share;

  const openPreview = (path: string, trigger: HTMLAnchorElement) => {
    previewTriggerRef.current = trigger;
    navigation.go({ shareId: share.id, path: route.path, previewPath: path });
  };

  const closePreview = () => {
    navigation.go(
      route.searchQuery === undefined
        ? { shareId: share.id, path: route.path }
        : {
            ...route,
            previewPath: undefined,
            previewShareId: undefined,
            previewMode: undefined,
          },
    );
    requestAnimationFrame(() => previewTriggerRef.current?.focus());
  };

  /**
   * Closes the preview of a file that is gone, deleted or moved outside
   * Crabinet: none of its actions can succeed, and a retry cannot bring it
   * back.
   */
  const closeMissingPreview = (path: string) => {
    if (activePreview.current !== path) return;
    navigation.go(
      route.searchQuery === undefined
        ? { shareId: share.id, path: route.path }
        : {
            ...route,
            previewPath: undefined,
            previewShareId: undefined,
            previewMode: undefined,
          },
      { replace: true },
    );
    showToast(
      `${path.split("/").at(-1) ?? path} is no longer available. It may have been deleted or moved.`,
      { tone: "warning" },
    );
    requestAnimationFrame(() => headingRef.current?.focus());
  };

  const changed = (
    completedOperation: EntryOperation,
    destinationPath?: string,
  ) => {
    setOperation(undefined);
    if (
      completedOperation.kind === "extract" &&
      destinationPath !== undefined
    ) {
      showToast(`Extracted to ${destinationPath.split("/").at(-1)}.`);
    } else if (
      completedOperation.kind === "move" &&
      destinationPath !== undefined
    ) {
      const folder = parentPath(destinationPath);
      showToast(
        `Moved ${completedOperation.entry.name} to ${folder ? folder.split("/").at(-1) : share.name}.`,
      );
    } else if (completedOperation.kind === "rename" && destinationPath) {
      showToast(
        `Renamed ${completedOperation.entry.name} to ${destinationPath.split("/").at(-1)}.`,
      );
    }
    if (completedOperation.kind === "create-file" && destinationPath) {
      showToast(`Created ${destinationPath.split("/").at(-1)}.`);
      navigation.go({
        shareId: share.id,
        path: route.path,
        previewPath: destinationPath,
      });
    } else if (
      completedOperation.kind === "delete" &&
      navigation.current().shareId === share.id &&
      navigation.current().path === completedOperation.path
    ) {
      navigation.go(
        { shareId: share.id, path: parentPath(completedOperation.path) },
        { replace: true },
      );
      requestAnimationFrame(() => headingRef.current?.focus());
    } else if (
      completedOperation.kind === "delete" &&
      activePreview.current === completedOperation.path
    ) {
      navigation.go({ shareId: share.id, path: route.path }, { replace: true });
      requestAnimationFrame(() => headingRef.current?.focus());
    } else if (
      (completedOperation.kind === "rename" ||
        completedOperation.kind === "move") &&
      destinationPath &&
      activePreview.current === completedOperation.path
    ) {
      navigation.go(
        {
          shareId: share.id,
          path: route.path,
          previewPath: destinationPath,
          ...(route.previewMode ? { previewMode: route.previewMode } : {}),
        },
        { replace: true },
      );
    }
    setRefreshKey((value) => value + 1);
  };

  const operateOnPreview = (kind: PreviewOperation) => {
    const previewPath = route.previewPath;
    if (!previewPath) return;
    previewOperationController.current?.abort();
    setPreviewOperationError(undefined);
    const listedEntry = page?.entries.find(
      (entry) => joinPath(route.path, entry.name) === previewPath,
    );
    if (listedEntry) {
      if (kind === "edit" && listedEntry.kind !== "file") return;
      if (kind === "delete") {
        setPendingDelete({ entry: listedEntry, path: previewPath });
        return;
      }
      setOperation({ kind, entry: listedEntry, path: previewPath });
      return;
    }
    // A deep-linked preview may name any path, including a folder. Never
    // guess its kind: the confirmation style depends on it.
    const controller = new AbortController();
    previewOperationController.current = controller;
    const location = operationLocation.current;
    api.metadata(share.id, previewPath, controller.signal).then(
      (metadata) => {
        if (
          controller.signal.aborted ||
          activePreview.current !== previewPath ||
          operationLocation.current !== location
        )
          return;
        if (kind === "edit" && metadata.kind !== "file") {
          setPreviewOperationError("Only files can be edited.");
          return;
        }
        if (kind === "delete") {
          setPendingDelete({
            entry: { name: metadata.name, kind: metadata.kind },
            path: previewPath,
          });
          return;
        }
        setOperation({
          kind,
          entry: { name: metadata.name, kind: metadata.kind },
          path: previewPath,
        });
      },
      (cause: unknown) => {
        if (controller.signal.aborted || isAborted(cause)) return;
        if (isUnauthorized(cause)) {
          onSessionExpired();
          return;
        }
        if (asApiError(cause).kind === "not-found") {
          closeMissingPreview(previewPath);
          return;
        }
        setPreviewOperationError(
          "This item could not be checked. Reload the folder and try again.",
        );
      },
    );
  };

  const chooseOperation = (operation: EntryOperation) => {
    if (operation.kind === "delete")
      setPendingDelete({ entry: operation.entry, path: operation.path });
    else setOperation(operation);
  };

  return (
    <div
      class={`browser-workspace${route.previewPath ? " has-preview" : ""}${route.previewPath && route.previewMode === "full" ? " preview-full" : ""}`}
    >
      <button
        ref={treeToggleRef}
        type="button"
        class="button button-secondary tree-drawer-toggle"
        aria-expanded={treeOpen}
        aria-controls="tree-drawer"
        onClick={() => setTreeOpen((open) => !open)}
      >
        <FolderTree size={18} aria-hidden="true" />
        Folders
      </button>
      {treeOpen && (
        <div
          class="tree-drawer-backdrop"
          aria-hidden="true"
          onClick={() => setTreeOpen(false)}
        />
      )}
      <div
        ref={treeDrawerRef}
        id="tree-drawer"
        class={`tree-drawer${treeOpen ? " is-open" : ""}`}
        onKeyDown={(event) => {
          if (event.key !== "Escape" || !treeOpen) return;
          event.stopPropagation();
          setTreeOpen(false);
          treeToggleRef.current?.focus();
        }}
      >
        <ShareTree
          api={api}
          shares={shares}
          revision={refreshKey}
          showHidden={showHiddenFiles}
          activeShareId={searchScope === "all" ? "" : searchedShare.id}
          activePath={searchScope === "share" ? "" : route.path}
          activeView={route.view === "trash" ? "trash" : undefined}
          navigation={navigation}
          onMove={(entry, path, destinationDirectory) =>
            setOperation({ kind: "move", entry, path, destinationDirectory })
          }
          onSessionExpired={onSessionExpired}
        />
      </div>
      {route.view === "trash" ? (
        <TrashView
          api={api}
          shares={shares}
          csrfToken={csrfToken}
          userId={userId}
          onSessionExpired={onSessionExpired}
          onSessionRefreshed={onSessionRefreshed}
          onChanged={() => setRefreshKey((value) => value + 1)}
        />
      ) : (
        <div class="directory-column">
          {pendingDelete && (
            <Modal
              title={`Delete ${pendingDelete.entry.name}?`}
              busy={Boolean(deletingPath)}
              onClose={() => setPendingDelete(undefined)}
            >
              <p>
                {pendingDelete.entry.kind === "directory"
                  ? `${pendingDelete.entry.name} and everything in it will move to Trash.`
                  : `${pendingDelete.entry.name} will move to Trash.`}{" "}
                You can restore it from Trash until it expires.
              </p>
              <p>
                Delete permanently skips Trash and cannot be undone. It does not
                wipe the data from the disk or from backups.
              </p>
              <div class="dialog-actions">
                <button
                  type="button"
                  class="button button-secondary"
                  disabled={Boolean(deletingPath)}
                  onClick={() => setPendingDelete(undefined)}
                >
                  Cancel
                </button>
                <button
                  type="button"
                  class="button button-danger-quiet"
                  disabled={Boolean(deletingPath)}
                  onClick={() =>
                    void deletePermanently(
                      pendingDelete.entry,
                      pendingDelete.path,
                    )
                  }
                >
                  {deletingPath && deleteAction === "permanent"
                    ? "Deleting…"
                    : "Delete permanently"}
                </button>
                <button
                  type="button"
                  class="button button-danger"
                  data-dialog-default
                  disabled={Boolean(deletingPath)}
                  onClick={() =>
                    void deleteToTrash(pendingDelete.entry, pendingDelete.path)
                  }
                >
                  {deletingPath && deleteAction === "trash"
                    ? "Moving…"
                    : "Move to Trash"}
                </button>
              </div>
            </Modal>
          )}
          {pendingBulkDelete && (
            <Modal
              title={`Delete ${itemCount(pendingBulkDelete.length)}?`}
              busy={bulkProgress !== undefined}
              onClose={() => setPendingBulkDelete(undefined)}
            >
              <p>
                The selected items, including everything in selected folders,
                will move to Trash. You can restore them from Trash until they
                expire.
              </p>
              <p>
                Delete permanently skips Trash and cannot be undone. It does not
                wipe the data from the disk or from backups.
              </p>
              <div class="dialog-actions">
                <button
                  type="button"
                  class="button button-secondary"
                  disabled={bulkProgress !== undefined}
                  onClick={() => setPendingBulkDelete(undefined)}
                >
                  Cancel
                </button>
                <button
                  type="button"
                  class="button button-danger-quiet"
                  disabled={bulkProgress !== undefined}
                  onClick={() =>
                    void deleteSelectionPermanently(pendingBulkDelete)
                  }
                >
                  {bulkProgress !== undefined && deleteAction === "permanent"
                    ? `Deleting… ${bulkProgress} of ${pendingBulkDelete.length}`
                    : "Delete permanently"}
                </button>
                <button
                  type="button"
                  class="button button-danger"
                  data-dialog-default
                  disabled={bulkProgress !== undefined}
                  onClick={() => void deleteSelection(pendingBulkDelete)}
                >
                  {bulkProgress !== undefined && deleteAction === "trash"
                    ? `Moving… ${bulkProgress} of ${pendingBulkDelete.length}`
                    : "Move to Trash"}
                </button>
              </div>
            </Modal>
          )}
          <section
            class="directory-panel"
            aria-labelledby={
              searching ? "search-results-title" : "directory-title"
            }
            onKeyDown={(event) => {
              if (
                event.key !== "Escape" ||
                event.defaultPrevented ||
                !selecting
              )
                return;
              event.preventDefault();
              clearSelection();
            }}
          >
            {deleteError && <Notice tone="danger">{deleteError}</Notice>}
            <nav class="breadcrumbs" aria-label="Breadcrumb">
              <ol>
                {searchScope === "all" ? (
                  <li>
                    <span class="breadcrumb-scope">All shares</span>
                  </li>
                ) : (
                  <li>
                    <a
                      href={directoryUrl(searchedShare.id, "")}
                      aria-current={
                        !searching && route.path === "" ? "page" : undefined
                      }
                      onClick={(event) => {
                        event.preventDefault();
                        navigation.go({ shareId: searchedShare.id, path: "" });
                      }}
                    >
                      {searchedShare.name}
                    </a>
                  </li>
                )}
                {(!searching || searchScope === "folder") &&
                  crumbs.map((crumb, index) => (
                    <li key={crumb.path}>
                      <span aria-hidden="true">/</span>
                      <a
                        href={directoryUrl(share.id, crumb.path)}
                        aria-current={
                          !searching && index === crumbs.length - 1
                            ? "page"
                            : undefined
                        }
                        onClick={(event) => {
                          event.preventDefault();
                          navigation.go({
                            shareId: share.id,
                            path: crumb.path,
                          });
                        }}
                      >
                        {crumb.name}
                      </a>
                    </li>
                  ))}
                {searching && (
                  <li>
                    <span aria-hidden="true">/</span>
                    <span class="breadcrumb-search" aria-current="page">
                      <Search size={15} aria-hidden="true" />
                      {route.searchQuery?.trim()
                        ? `Search “${route.searchQuery.trim()}”`
                        : "Search"}
                    </span>
                  </li>
                )}
              </ol>
            </nav>

            {!searching && (
              <>
                <div class="directory-heading" ref={headingRowRef}>
                  <div>
                    <h1 id="directory-title" ref={headingRef} tabIndex={-1}>
                      {crumbs.at(-1)?.name ?? share.name}
                    </h1>
                  </div>
                  <div
                    class={`directory-heading-actions${headingActionsCompact ? " is-compact" : ""}`}
                  >
                    {writable && (
                      <WriteToolbar
                        onCreateFile={() =>
                          setOperation({ kind: "create-file" })
                        }
                        onCreateFolder={() =>
                          setOperation({ kind: "create-folder" })
                        }
                        onUpload={(files) =>
                          onUpload({
                            id: crypto.randomUUID(),
                            files,
                            directory: route.path,
                            shareId: share.id,
                            shareName: share.name,
                          })
                        }
                      />
                    )}
                    <ArchiveDownloadLink
                      shareId={share.id}
                      path={route.path}
                      name={crumbs.at(-1)?.name ?? share.name}
                      checking={archive.checking}
                      onDownload={() =>
                        void archive.download(
                          route.path,
                          crumbs.at(-1)?.name ?? share.name,
                        )
                      }
                    />
                    <CopyPathButton
                      value={`${share.id}${route.path ? `/${route.path}` : ""}`}
                      label={`Copy full path for ${crumbs.at(-1)?.name ?? share.name}`}
                    />
                    {writable && route.path !== "" && (
                      <TooltipButton
                        className="icon-button-danger"
                        label={`Delete ${crumbs.at(-1)!.name}`}
                        onClick={() =>
                          setPendingDelete({
                            entry: {
                              name: crumbs.at(-1)!.name,
                              kind: "directory",
                            },
                            path: route.path,
                          })
                        }
                      >
                        <Trash2 size={19} aria-hidden="true" />
                      </TooltipButton>
                    )}
                  </div>
                </div>

                <div class="sr-only" role="status" aria-live="polite">
                  {loading
                    ? "Loading folder"
                    : page
                      ? `${visibleEntries.length} items loaded`
                      : "Folder unavailable"}
                </div>
              </>
            )}

            {searchResults}

            {route.searchQuery !== undefined ? null : loading ? (
              <DirectorySkeleton />
            ) : error && !page ? (
              <DirectoryError
                error={error}
                shareId={share.id}
                path={route.path}
                navigation={navigation}
                retry={() => setRefreshKey((value) => value + 1)}
              />
            ) : page && visibleEntries.length === 0 ? (
              <EmptyState
                title={
                  showHiddenFiles
                    ? "This folder is empty"
                    : "No visible files or folders"
                }
                detail={
                  showHiddenFiles
                    ? "There are no files or folders here."
                    : "Turn on Show hidden files in Settings to include dotfiles and dotfolders."
                }
              />
            ) : page ? (
              <>
                {selecting && (
                  <SelectionBar
                    count={selectedEntries.length}
                    total={visibleEntries.length}
                    writable={writable}
                    busy={archive.checking || bulkProgress !== undefined}
                    onToggleAll={toggleAllSelected}
                    canCompress={
                      selectedEntries.length !== 1 ||
                      canCompressEntry(selectedEntries[0]!)
                    }
                    onCompress={() => {
                      const first = selectedEntries[0];
                      if (!first) return;
                      setOperation({
                        kind: "compress",
                        entry: first,
                        path: joinPath(route.path, first.name),
                        sources: selectedEntries.map((entry) =>
                          joinPath(route.path, entry.name),
                        ),
                      });
                    }}
                    onDownload={() =>
                      void archive.download(
                        selectedEntries.map((entry) =>
                          joinPath(route.path, entry.name),
                        ),
                        selectedEntries.length === 1
                          ? selectedEntries[0]!.name
                          : undefined,
                      )
                    }
                    onDelete={() =>
                      setPendingBulkDelete(
                        selectedEntries.map((entry) => ({
                          entry,
                          path: joinPath(route.path, entry.name),
                        })),
                      )
                    }
                    onClear={() => {
                      clearSelection();
                      headingRef.current?.focus();
                    }}
                  />
                )}
                <EntryList
                  listRef={entryListRef}
                  entries={visibleEntries}
                  folderSizes={folderSizesEnabled ? folderSizes : undefined}
                  shareId={share.id}
                  path={route.path}
                  selectedPath={route.previewPath ?? undefined}
                  navigation={navigation}
                  onOpenPreview={openPreview}
                  writable={writable}
                  onOperation={chooseOperation}
                  checked={selection.names}
                  onToggleChecked={toggleSelected}
                  onDownloadArchive={(path, name) =>
                    void archive.download(path, name)
                  }
                />
                {error && (
                  <Notice tone="danger">
                    More items could not be loaded. The folder may have changed;
                    use Load more to try again.
                  </Notice>
                )}
                {page.nextCursor && (
                  <div class="load-more">
                    <Button
                      variant="secondary"
                      busy={loadingMore}
                      onClick={loadMore}
                    >
                      {loadingMore ? "Loading…" : "Load more"}
                    </Button>
                  </div>
                )}
              </>
            ) : null}
          </section>
        </div>
      )}
      {route.view !== "trash" && route.previewPath && (
        <PreviewPanel
          key={`${route.previewShareId ?? share.id}:${route.previewPath}`}
          api={api}
          path={route.previewPath}
          shareId={route.previewShareId ?? share.id}
          revision={refreshKey}
          writable={writable && route.searchQuery === undefined}
          fullScreen={route.previewMode === "full"}
          showUnixMetadata={showUnixMetadata}
          onChangePermissions={async (metadata, mode, signal) => {
            await withCsrfRetry(
              api,
              csrfToken,
              userId,
              onSessionRefreshed,
              (token) =>
                api.changePermissions(
                  metadata.shareId,
                  metadata.path,
                  mode,
                  metadata.mode!,
                  metadata.etag,
                  token,
                  signal,
                ),
            );
            setRefreshKey((current) => current + 1);
            showToast("Permissions updated.");
          }}
          onOperation={operateOnPreview}
          operationError={previewOperationError}
          onClose={closePreview}
          onMissing={closeMissingPreview}
          onToggleFullScreen={() =>
            navigation.go({
              ...route,
              shareId: share.id,
              path: route.path,
              previewPath: route.previewPath,
              previewMode: route.previewMode === "full" ? "side" : "full",
            })
          }
          onSessionExpired={onSessionExpired}
        />
      )}
      {route.view !== "trash" && operation && (
        <OperationDialog
          api={api}
          csrfToken={csrfToken}
          operation={operation}
          directory={route.path}
          shareId={share.id}
          shareName={share.name}
          autosave={autosave}
          wrapLines={wrapLines}
          onClose={() => setOperation(undefined)}
          onChanged={changed}
          onSessionExpired={onSessionExpired}
          onSessionRefreshed={onSessionRefreshed}
          userId={userId}
        />
      )}
      {fileDragActive && (
        <div
          class="upload-drop-overlay"
          data-testid="upload-drop-overlay"
          role="status"
          aria-live="polite"
        >
          <div class="upload-drop-overlay-content">
            <Upload size={42} strokeWidth={1.8} aria-hidden="true" />
            {writable ? (
              <>
                <strong>Drop files to upload</strong>
                <span>
                  Upload to {share.name}
                  {route.path ? ` / ${route.path}` : ""}
                </span>
              </>
            ) : (
              <>
                <strong>Upload unavailable</strong>
                <span>{share.name} is read only</span>
              </>
            )}
          </div>
        </div>
      )}
    </div>
  );
}

function EntryList({
  listRef,
  entries,
  folderSizes,
  shareId,
  path,
  selectedPath,
  navigation,
  onOpenPreview,
  writable,
  onOperation,
  checked,
  onToggleChecked,
  onDownloadArchive,
}: {
  listRef: RefObject<HTMLDivElement>;
  entries: DirectoryEntry[];
  /** Sizes of the listed folders; absent when the server computes none. */
  folderSizes?: ReadonlyMap<string, FolderSizeState>;
  shareId: string;
  path: string;
  selectedPath?: string;
  navigation: BrowserNavigation;
  onOpenPreview: (path: string, trigger: HTMLAnchorElement) => void;
  writable: boolean;
  onOperation: (operation: EntryOperation) => void;
  /** Names of the entries ticked for bulk actions. */
  checked: ReadonlySet<string>;
  /** `range` extends from the last toggled row, as on Shift-click. */
  onToggleChecked: (name: string, range: boolean) => void;
  onDownloadArchive: (path: string, name: string) => void;
}) {
  return (
    <div
      ref={listRef}
      class={`entry-list${checked.size > 0 ? " has-checked" : ""}`}
      role="list"
      aria-label="Folder contents"
    >
      {entries.map((entry) => {
        const key = `${entry.kind}:${entry.name}`;
        const entryPath = joinPath(path, entry.name);
        const selected = entry.kind === "file" && selectedPath === entryPath;
        const isChecked = checked.has(entry.name);
        return (
          <div
            class={`entry-row${selected ? " is-selected" : ""}${isChecked ? " is-checked" : ""}`}
            role="listitem"
            key={key}
            draggable={writable}
            onDragStart={(event) =>
              beginEntryDrag(event, shareId, entryPath, entry)
            }
          >
            {/* The icon doubles as the row's checkbox: hovering the icon,
                focusing the checkbox from the keyboard, or selecting
                anything shows the checkbox in its place, and a tap on it
                toggles the row (see styles.css). */}
            <label
              class="entry-select"
              onMouseDown={(event) => {
                // Shift-click would otherwise also select the rows' text.
                if (event.shiftKey) event.preventDefault();
              }}
            >
              <span
                class={`entry-icon entry-icon-${entry.kind}`}
                aria-hidden="true"
              >
                <EntryIcon entry={entry} size={22} strokeWidth={1.8} />
              </span>
              <input
                class="selection-checkbox entry-checkbox"
                type="checkbox"
                aria-label={`Select ${entry.name}`}
                checked={isChecked}
                onClick={(event) => {
                  event.stopPropagation();
                  onToggleChecked(entry.name, event.shiftKey);
                }}
              />
            </label>
            <div class="entry-primary">
              {entry.kind === "directory" ? (
                <a
                  class="entry-name"
                  href={directoryUrl(shareId, joinPath(path, entry.name))}
                  onClick={(event) => {
                    event.preventDefault();
                    navigation.go({
                      shareId,
                      path: joinPath(path, entry.name),
                    });
                  }}
                >
                  <EntryNameText name={entry.name} />
                </a>
              ) : (
                <a
                  class="entry-name"
                  href={previewRouteUrl(
                    shareId,
                    path,
                    joinPath(path, entry.name),
                  )}
                  aria-current={selected ? "location" : undefined}
                  onClick={(event) => {
                    event.preventDefault();
                    onOpenPreview(
                      joinPath(path, entry.name),
                      event.currentTarget,
                    );
                  }}
                >
                  <EntryNameText name={entry.name} />
                </a>
              )}
              <span class="entry-kind">
                {entry.modifiedAtMs !== undefined ? (
                  <>
                    <span class="sr-only">
                      {entry.kind === "directory" ? "Folder" : "File"},
                      modified{" "}
                    </span>
                    <time dateTime={isoTimestamp(entry.modifiedAtMs)}>
                      {formatTimestamp(entry.modifiedAtMs)}
                    </time>
                  </>
                ) : entry.kind === "directory" ? (
                  "Folder"
                ) : (
                  "File"
                )}
              </span>
            </div>
            {entry.kind === "directory" && folderSizes ? (
              <span class="entry-meta" data-folder-size={entry.name}>
                <FolderSizeValue
                  state={folderSizes.get(entry.name)}
                  format={formatSize}
                />
              </span>
            ) : (
              <span class="entry-meta">
                {entry.kind === "file" ? formatSize(entry.size) : ""}
              </span>
            )}
            <EntryActionButtons
              entry={entry}
              path={entryPath}
              copyPath={`${shareId}/${entryPath}`}
              download={
                entry.kind === "directory"
                  ? {
                      href: archiveUrl(shareId, entryPath),
                      onArchive: () => onDownloadArchive(entryPath, entry.name),
                    }
                  : { href: downloadUrl(shareId, entryPath) }
              }
              writable={writable}
              onOperation={onOperation}
            />
          </div>
        );
      })}
    </div>
  );
}

type PreviewOperation =
  "edit" | "rename" | "move" | "delete" | "compress" | "extract";

interface PreviewPanelProps {
  api: ApiClient;
  path: string;
  shareId: string;
  revision: number;
  writable: boolean;
  fullScreen: boolean;
  showUnixMetadata: boolean;
  onChangePermissions: (
    metadata: EntryMetadata,
    mode: string,
    signal: AbortSignal,
  ) => Promise<void>;
  onOperation: (kind: PreviewOperation) => void;
  operationError?: string;
  onClose: () => void;
  /** The file is gone: the panel has nothing left to show or act on. */
  onMissing: (path: string) => void;
  onToggleFullScreen: () => void;
  onSessionExpired: () => void;
}

type PreviewState =
  | { status: "loading" }
  | { status: "ready"; document: PreviewDocument }
  | { status: "error"; error: ApiError };

type PreviewMetadataState =
  | { status: "loading" }
  | { status: "ready"; metadata: EntryMetadata }
  | { status: "unavailable" };

function PreviewPanel({
  api,
  path,
  shareId,
  revision,
  writable,
  fullScreen,
  showUnixMetadata,
  onChangePermissions,
  onOperation,
  operationError,
  onClose,
  onMissing,
  onToggleFullScreen,
  onSessionExpired,
}: PreviewPanelProps) {
  const [state, setState] = useState<PreviewState>({ status: "loading" });
  const [metadataState, setMetadataState] = useState<PreviewMetadataState>({
    status: "loading",
  });
  const [refreshKey, setRefreshKey] = useState(0);
  const [editingPermissions, setEditingPermissions] = useState<EntryMetadata>();
  const titleRef = useRef<HTMLHeadingElement>(null);
  const panelRef = useRef<HTMLElement>(null);
  const filename = path.split("/").at(-1) ?? path;
  const shownPath = useRef<string>();
  // A new callback on every parent render must not reload the preview.
  const missing = useRef(onMissing);
  missing.current = onMissing;

  useEffect(() => {
    const controller = new AbortController();
    // A change event reloads the file already on screen; keep it until the
    // new content arrives instead of flashing through the loading state.
    const shown = `${shareId}\u0000${path}`;
    if (shownPath.current !== shown) {
      shownPath.current = shown;
      setState({ status: "loading" });
      setMetadataState({ status: "loading" });
    }
    const load = async () => {
      try {
        const document = await api.preview(shareId, path, controller.signal);
        if (!controller.signal.aborted) setState({ status: "ready", document });
      } catch (cause) {
        if (controller.signal.aborted || isAborted(cause)) return;
        if (isUnauthorized(cause)) {
          onSessionExpired();
          return;
        }
        const error = asApiError(cause);
        if (error.kind === "not-found") {
          missing.current(path);
          return;
        }
        setState({ status: "error", error });
      }
      if (controller.signal.aborted) return;
      try {
        const metadata = await api.metadata(shareId, path, controller.signal);
        if (!controller.signal.aborted) {
          setMetadataState({ status: "ready", metadata });
        }
      } catch (cause) {
        if (controller.signal.aborted || isAborted(cause)) return;
        if (isUnauthorized(cause)) {
          onSessionExpired();
          return;
        }
        setMetadataState({ status: "unavailable" });
      }
    };
    void load();
    return () => controller.abort();
  }, [api, onSessionExpired, path, refreshKey, revision, shareId]);

  useEffect(() => {
    const timer = window.setTimeout(() => titleRef.current?.focus(), 0);
    return () => window.clearTimeout(timer);
  }, [path]);

  useEffect(() => {
    if (!fullScreen) return;
    document.documentElement.classList.add("preview-fullscreen-open");
    return () =>
      document.documentElement.classList.remove("preview-fullscreen-open");
  }, [fullScreen]);

  // The parent passes a new callback on every render; reading it through a
  // ref keeps the modal effect, and its focus handling, to one run per
  // expansion.
  const toggleFullScreen = useRef(onToggleFullScreen);
  toggleFullScreen.current = onToggleFullScreen;

  useEffect(() => {
    if (!fullScreen) return;
    const previousFocus = document.activeElement as HTMLElement | null;
    const focusTimer = window.setTimeout(() => titleRef.current?.focus(), 0);
    const handleModalKeys = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        toggleFullScreen.current();
        return;
      }
      if (event.key !== "Tab" || !panelRef.current) return;
      const focusable = Array.from(
        panelRef.current.querySelectorAll<HTMLElement>(
          "button:not(:disabled), input:not(:disabled), textarea:not(:disabled), select:not(:disabled), [href]",
        ),
      );
      if (focusable.length === 0) return;
      const first = focusable[0]!;
      const last = focusable.at(-1)!;
      if (event.shiftKey && document.activeElement === first) {
        event.preventDefault();
        last.focus();
      } else if (!event.shiftKey && document.activeElement === last) {
        event.preventDefault();
        first.focus();
      }
    };
    window.addEventListener("keydown", handleModalKeys);
    const panel = panelRef.current;
    return () => {
      window.clearTimeout(focusTimer);
      window.removeEventListener("keydown", handleModalKeys);
      // Collapsing keeps the side panel open: focus returns to its expand
      // button. A panel that closed outright leaves focus to its opener.
      const expand = panel?.querySelector<HTMLElement>(
        ".preview-fullscreen-button",
      );
      if (panel?.isConnected && expand) expand.focus();
      else if (previousFocus?.isConnected) previousFocus.focus();
    };
  }, [fullScreen]);

  const metadata =
    metadataState.status === "ready" ? metadataState.metadata : undefined;
  const previewDocument = state.status === "ready" ? state.document : undefined;
  // The editor accepts the same UTF-8 text, within the same size limit, that
  // the preview does. Binary, oversized, and unreadable files fail to preview,
  // and images, PDFs, audio, and video preview without being text, so none of
  // them offer Edit.
  const editable =
    previewDocument !== undefined &&
    !isStreamedPreviewKind(previewDocument.kind) &&
    !previewDocument.truncated;
  // Only files the server classified as openable get the inline new-tab
  // action; everything else keeps Download alone.
  const openable = previewDocument?.openable === true;
  const assetRevision = `${revision}-${refreshKey}`;

  return (
    <>
      {fullScreen && (
        <div
          class="preview-modal-backdrop"
          aria-hidden="true"
          onClick={onToggleFullScreen}
        />
      )}
      <aside
        ref={panelRef}
        class={`preview-panel${fullScreen ? " is-fullscreen" : ""}`}
        aria-labelledby="preview-title"
        role={fullScreen ? "dialog" : undefined}
        aria-modal={fullScreen ? "true" : undefined}
      >
        <header class="preview-header">
          <div class="preview-heading">
            <p class="eyebrow">
              {fullScreen ? "Expanded preview" : "File preview"}
            </p>
            <h2 id="preview-title" ref={titleRef} tabIndex={-1}>
              {filename}
            </h2>
            {parentPath(path) && (
              <p class="preview-path" title={path}>
                in {parentPath(path)}
              </p>
            )}
          </div>
          <div class="preview-window-actions">
            <TooltipButton
              className="preview-fullscreen-button tooltip-below"
              onClick={onToggleFullScreen}
              label={fullScreen ? "Restore side preview" : "Expand preview"}
            >
              {fullScreen ? (
                <Minimize2 size={18} aria-hidden="true" />
              ) : (
                <Maximize2 size={18} aria-hidden="true" />
              )}
            </TooltipButton>
            {/* In the expanded view, X only leaves it, like Escape and the
                backdrop; the side panel's own X closes the preview. */}
            <TooltipButton
              className="tooltip-below"
              onClick={fullScreen ? onToggleFullScreen : onClose}
              label={
                fullScreen
                  ? "Exit expanded preview"
                  : `Close preview of ${filename}`
              }
            >
              <X size={20} aria-hidden="true" />
            </TooltipButton>
          </div>
        </header>

        <div class="preview-actions" role="group" aria-label="File actions">
          {writable && editable && (
            <button
              type="button"
              class="button button-primary preview-edit-button"
              aria-label={`Edit ${filename}`}
              onClick={() => onOperation("edit")}
            >
              <FilePenLine size={18} aria-hidden="true" />
              Edit
            </button>
          )}
          <CopyPathButton
            value={`${shareId}/${path}`}
            label={`Copy full path for ${filename}`}
            className="icon-button"
          />
          {writable && (
            <>
              {canCompressEntry({
                name: filename,
                kind: metadata?.kind ?? "file",
              }) && (
                <TooltipButton
                  onClick={() => onOperation("compress")}
                  label={`Compress ${filename}`}
                >
                  <Archive size={19} aria-hidden="true" />
                </TooltipButton>
              )}
              {metadata?.kind === "file" && archiveFormat(filename) && (
                <TooltipButton
                  onClick={() => onOperation("extract")}
                  label={`Extract ${filename}`}
                >
                  <ArchiveRestore size={19} aria-hidden="true" />
                </TooltipButton>
              )}
              <TooltipButton
                onClick={() => onOperation("rename")}
                label={`Rename ${filename}`}
              >
                <Pencil size={19} aria-hidden="true" />
              </TooltipButton>
              <TooltipButton
                onClick={() => onOperation("move")}
                label={`Move ${filename}`}
              >
                <FolderInput size={19} aria-hidden="true" />
              </TooltipButton>
              <TooltipButton
                className="icon-button-danger"
                onClick={() => onOperation("delete")}
                label={`Delete ${filename}`}
              >
                <Trash2 size={19} aria-hidden="true" />
              </TooltipButton>
            </>
          )}
          {openable && (
            <TooltipLink
              href={openUrl(shareId, path)}
              target="_blank"
              rel="noopener noreferrer"
              label={`Open ${filename} in a new tab`}
            >
              <ExternalLink size={19} aria-hidden="true" />
            </TooltipLink>
          )}
          <TooltipLink
            href={downloadUrl(shareId, path)}
            label={`Download ${filename}`}
          >
            <Download size={19} aria-hidden="true" />
          </TooltipLink>
        </div>
        {operationError && <Notice tone="danger">{operationError}</Notice>}

        <dl
          class={`preview-metadata${showUnixMetadata ? "" : " preview-metadata-basic"}`}
          aria-label="File details"
        >
          <div>
            <dt>Size</dt>
            <dd>{formatSize(metadata?.size ?? previewDocument?.size)}</dd>
          </div>
          <div>
            <dt>Type</dt>
            <dd>{previewTypeLabel(previewDocument, filename)}</dd>
          </div>
          <div>
            <dt>Modified</dt>
            <dd>
              {metadataState.status === "loading"
                ? "Loading…"
                : formatTimestamp(metadata?.modifiedAtMs)}
            </dd>
          </div>
          <div>
            <dt>Created</dt>
            <dd>
              {metadataState.status === "loading"
                ? "Loading…"
                : formatTimestamp(metadata?.createdAtMs)}
            </dd>
          </div>
          {showUnixMetadata && (
            <>
              <div>
                <dt>Permissions</dt>
                <dd>
                  {metadataState.status === "loading"
                    ? "Loading…"
                    : (metadata?.mode ?? "—")}
                  {writable && metadata?.mode && (
                    <button
                      type="button"
                      class="permissions-edit"
                      aria-label={`Change permissions for ${filename}`}
                      onClick={() => setEditingPermissions(metadata)}
                    >
                      <Pencil size={13} aria-hidden="true" />
                    </button>
                  )}
                </dd>
              </div>
              <div>
                <dt>Owner</dt>
                <dd>
                  {metadataState.status === "loading" ? (
                    "Loading…"
                  ) : metadata?.uid !== undefined &&
                    metadata?.gid !== undefined ? (
                    <span
                      title={`User ID ${metadata.uid} · Group ID ${metadata.gid}`}
                    >
                      {metadata.ownerUser ?? metadata.uid} :{" "}
                      {metadata.ownerGroup ?? metadata.gid}
                    </span>
                  ) : (
                    "—"
                  )}
                </dd>
              </div>
            </>
          )}
        </dl>

        {editingPermissions && (
          <PermissionsDialog
            metadata={editingPermissions}
            onSave={(mode, signal) =>
              onChangePermissions(editingPermissions, mode, signal)
            }
            onClose={() => setEditingPermissions(undefined)}
            onSessionExpired={onSessionExpired}
          />
        )}
        <div class="preview-body">
          {state.status === "loading" ? (
            <p class="status-message" role="status" aria-live="polite">
              Loading preview…
            </p>
          ) : state.status === "error" ? (
            <PreviewErrorState
              error={state.error}
              retry={() => setRefreshKey((value) => value + 1)}
            />
          ) : (
            <PreviewContent
              document={state.document}
              htmlSourceUrl={`${htmlPreviewUrl(shareId, path)}&v=${assetRevision}`}
              htmlRenderedUrl={`${renderedHtmlPreviewUrl(shareId, path)}&v=${assetRevision}`}
              htmlRenderedViewUrl={renderedHtmlViewUrl(shareId, path)}
              imageUrl={`${imagePreviewUrl(shareId, path)}&v=${assetRevision}`}
              svgUrl={`${svgPreviewUrl(shareId, path)}&v=${assetRevision}`}
              thumbnailUrl={`${thumbnailUrl(shareId, path, 1600)}&v=${assetRevision}`}
              inlineUrl={`${openUrl(shareId, path)}&v=${assetRevision}`}
              downloadUrl={downloadUrl(shareId, path)}
              filename={filename}
              expanded={fullScreen}
              onExpand={onToggleFullScreen}
            />
          )}
        </div>
      </aside>
    </>
  );
}

function PreviewContent({
  document,
  htmlSourceUrl,
  htmlRenderedUrl,
  htmlRenderedViewUrl,
  imageUrl,
  svgUrl,
  thumbnailUrl,
  inlineUrl,
  downloadUrl,
  filename,
  expanded,
  onExpand,
}: {
  document: PreviewDocument;
  htmlSourceUrl: string;
  htmlRenderedUrl: string;
  htmlRenderedViewUrl: string;
  imageUrl: string;
  /** The whole SVG document as an image, for `svg` documents. */
  svgUrl: string;
  /** The 1600-pixel server thumbnail, for images and RAW files. */
  thumbnailUrl: string;
  /** The inline route, for media elements and the PDF preview. */
  inlineUrl: string;
  /** The attachment download, offered where the browser cannot show a file. */
  downloadUrl: string;
  filename: string;
  /** The preview fills the window. */
  expanded: boolean;
  /** Expands the preview, from inside the side panel. */
  onExpand: () => void;
}) {
  // Only the head of a large HTML file arrived, so the panel shows it as
  // source alone. Within the server's render limit, the full-window viewer
  // still renders the whole file.
  if (document.kind === "html_source" && document.truncated) {
    return (
      <HtmlHeadPreview
        document={document}
        renderedViewUrl={htmlRenderedViewUrl}
      />
    );
  }

  if (document.kind === "html_source") {
    return (
      <HtmlPreview
        filename={filename}
        source={document.source}
        renderedUrl={htmlRenderedUrl}
        renderedViewUrl={htmlRenderedViewUrl}
        sourceUrl={htmlSourceUrl}
      />
    );
  }

  if (document.kind === "image" || document.kind === "raw") {
    return (
      <ImagePreview
        key={`${thumbnailUrl}\u0000${imageUrl}`}
        document={document}
        filename={filename}
        originalUrl={document.kind === "image" ? imageUrl : undefined}
        thumbnailUrl={document.thumbnailable ? thumbnailUrl : undefined}
        downloadUrl={downloadUrl}
      />
    );
  }

  if (document.kind === "pdf") {
    return (
      <PdfPages
        url={inlineUrl}
        filename={filename}
        expanded={expanded}
        onExpand={onExpand}
      />
    );
  }

  if (document.kind === "audio" || document.kind === "video") {
    return (
      <MediaPreview
        key={inlineUrl}
        document={document}
        url={inlineUrl}
        filename={filename}
        downloadUrl={downloadUrl}
      />
    );
  }

  if (document.kind === "markdown_source") {
    return <MarkdownPreview document={document} filename={filename} />;
  }

  if (document.kind === "code" && document.language === "mermaid") {
    return <MarkdownPreview document={document} filename={filename} diagram />;
  }

  if (document.kind === "svg") {
    return (
      <SvgPreview
        key={svgUrl}
        document={document}
        filename={filename}
        imageUrl={svgUrl}
      />
    );
  }

  return <SourcePreview document={document} />;
}

/** `MediaError` codes, which jsdom and older engines may not expose by name. */
const mediaErrDecode = 3;
const mediaErrSrcNotSupported = 4;

/** Names for the media types the server derives, used in the fallback. */
const mediaFormatNames: Record<string, string> = {
  "audio/flac": "FLAC audio",
  "audio/mp4": "MP4 audio",
  "audio/mpeg": "MP3 audio",
  "audio/ogg": "Ogg audio",
  "audio/wav": "WAV audio",
  "video/mp4": "MP4 video",
  "video/ogg": "Ogg video",
  "video/webm": "WebM video",
};

/** Readable names for RFC 6381 codec names, matched by prefix. */
const codecNames: ReadonlyArray<readonly [string, string]> = [
  ["vp8", "VP8"],
  ["vp9", "VP9"],
  ["vp09", "VP9"],
  ["av01", "AV1"],
  ["avc1", "H.264"],
  ["avc3", "H.264"],
  ["hvc1", "HEVC"],
  ["hev1", "HEVC"],
  ["mp4a.40", "AAC"],
  ["mp4a.6b", "MP3"],
  ["mp4a.69", "MP3"],
  ["opus", "Opus"],
  ["vorbis", "Vorbis"],
  ["flac", "FLAC"],
  ["ac-3", "AC-3"],
  ["ec-3", "E-AC-3"],
];

/** `VP9/Opus` for `vp9, opus`. */
function codecLabel(codecs: string): string {
  const labels = codecs.split(", ").map((codec) => {
    const lower = codec.toLowerCase();
    return (
      codecNames.find(
        ([prefix]) => lower === prefix || lower.startsWith(`${prefix}.`),
      )?.[1] ?? codec
    );
  });
  return [...new Set(labels)].join("/");
}

/**
 * Whether the browser says outright that it cannot decode this file's
 * codecs. `maybe` and `probably` both get the player; only an empty answer
 * for codecs the server named skips it.
 */
function browserCannotPlay(document: PreviewDocument): boolean {
  if (!document.codecs || !document.mimeType) return false;
  const element = window.document.createElement(
    document.kind === "audio" ? "audio" : "video",
  );
  return (
    element.canPlayType(`${document.mimeType}; codecs="${document.codecs}"`) ===
    ""
  );
}

/**
 * Audio or video from the inline route, with a spinner until its metadata.
 * The server streams the original without transcoding, so a file whose
 * codecs the browser cannot decode offers its download instead: known
 * before loading from `canPlayType`, or when the element reports a decode
 * or unsupported-source error.
 */
function MediaPreview({
  document,
  url,
  filename,
  downloadUrl,
}: {
  document: PreviewDocument;
  url: string;
  filename: string;
  downloadUrl?: string;
}) {
  const [unplayable, setUnplayable] = useState(() =>
    browserCannotPlay(document),
  );
  const [loading, setLoading] = useState(true);
  const done = () => setLoading(false);
  const failed = (event: JSX.TargetedEvent<HTMLMediaElement>) => {
    setLoading(false);
    const code = event.currentTarget.error?.code;
    // A network failure or an aborted load says nothing about the codecs.
    if (code === mediaErrDecode || code === mediaErrSrcNotSupported) {
      setUnplayable(true);
    }
  };
  const isAudio = document.kind === "audio";

  if (unplayable) {
    const format =
      mediaFormatNames[document.mimeType ?? ""] ??
      (isAudio ? "audio file" : "video");
    const codecs = document.codecs ? ` (${codecLabel(document.codecs)})` : "";
    return (
      <div class="preview-error" role="alert">
        <h3>No preview in this browser</h3>
        <p>
          This browser can't play this {format}
          {codecs}. Download it to play it in another app.
        </p>
        {downloadUrl && (
          <a class="button button-secondary" href={downloadUrl}>
            <Download size={17} aria-hidden="true" />
            {isAudio ? "Download audio" : "Download video"}
          </a>
        )}
      </div>
    );
  }

  return (
    <figure class="media-preview">
      <div class="preview-loading-frame">
        {isAudio ? (
          <audio
            src={url}
            controls
            preload="metadata"
            aria-label={`Audio preview of ${filename}`}
            onLoadedMetadata={done}
            onError={failed}
          />
        ) : (
          <video
            src={url}
            controls
            preload="metadata"
            playsInline
            aria-label={`Video preview of ${filename}`}
            onLoadedMetadata={done}
            onError={failed}
          />
        )}
        {loading && <LoadingSpinner />}
      </div>
      <figcaption>
        {document.mimeType}
        {document.codecs ? ` · ${document.codecs}` : ""}
      </figcaption>
    </figure>
  );
}

/**
 * An `<img>` with a spinner over it until it loads or fails. The spinner
 * follows the current `src`, so a retried or replaced source shows it again.
 */
function LoadingImage({
  src,
  alt,
  onError,
}: {
  src: string | undefined;
  alt: string;
  onError: () => void;
}) {
  const [settled, setSettled] = useState<string | undefined>(undefined);
  const loading = src !== undefined && settled !== src;
  return (
    <div class={`preview-loading-frame${loading ? " is-loading" : ""}`}>
      <img
        src={src}
        alt={alt}
        draggable={false}
        onLoad={() => setSettled(src)}
        onError={() => {
          setSettled(src);
          onError();
        }}
      />
      {loading && <LoadingSpinner />}
    </div>
  );
}

/** "Showing the first N lines (SIZE) of TOTAL" for a head-only preview. */
function TruncationNotice({ document }: { document: PreviewDocument }) {
  if (!document.truncated) return null;
  const lines = document.shownLines ?? 0;
  const shown =
    document.shownBytes ?? new TextEncoder().encode(document.source).length;
  const text =
    `Showing the first ${lines} ${lines === 1 ? "line" : "lines"} ` +
    `(${formatSize(shown)}) of ${formatSize(document.size)}. ` +
    "Open in new tab or download for the full file.";
  return <Notice tone="warning">{text}</Notice>;
}

type ImagePreviewState =
  | { mode: "thumbnail"; attempt: number; checked: boolean }
  | { mode: "checking"; attempt: number; checked: boolean }
  | { mode: "original" }
  | { mode: "busy"; attempt: number }
  | {
      mode: "failed";
      reason: "too-large" | "unsupported" | "undecodable" | "other";
    };

/**
 * Shows the server thumbnail, which keeps large photos out of the browser,
 * and falls back to the original for formats the browser decodes itself. An
 * `<img>` cannot see why it failed, so a failed thumbnail is requested once
 * more to read the status: `429` offers a retry, anything else falls back to
 * the original image or, for RAW files, explains why nothing can be shown.
 * A HEIC or HEIF original that the browser cannot decode offers its download.
 */
function ImagePreview({
  document,
  filename,
  originalUrl,
  thumbnailUrl,
  downloadUrl,
}: {
  document: PreviewDocument;
  filename: string;
  /** The browser-decodable original, absent for RAW files. */
  originalUrl?: string;
  thumbnailUrl?: string;
  downloadUrl?: string;
}) {
  const [state, setState] = useState<ImagePreviewState>(() =>
    thumbnailUrl
      ? { mode: "thumbnail", attempt: 0, checked: false }
      : originalUrl
        ? { mode: "original" }
        : { mode: "failed", reason: "unsupported" },
  );

  const fallBack = (reason: "too-large" | "unsupported" | "other") =>
    setState(originalUrl ? { mode: "original" } : { mode: "failed", reason });

  useEffect(() => {
    if (state.mode !== "checking" || !thumbnailUrl) return;
    const controller = new AbortController();
    const { attempt, checked } = state;
    thumbnailStatus(thumbnailUrl, controller.signal).then(
      () => {
        if (controller.signal.aborted) return;
        // The thumbnail now succeeds, for example once a busy server has
        // capacity again: load it once more, but never loop.
        if (checked) fallBack("other");
        else
          setState({ mode: "thumbnail", attempt: attempt + 1, checked: true });
      },
      (cause: unknown) => {
        if (controller.signal.aborted || isAborted(cause)) return;
        const status = cause instanceof ApiError ? cause.status : undefined;
        if (status === 429) setState({ mode: "busy", attempt });
        else if (status === 413) fallBack("too-large");
        else if (status === 415) fallBack("unsupported");
        else fallBack("other");
      },
    );
    return () => controller.abort();
    // fallBack reads only props that also key this component.
  }, [state, thumbnailUrl]);

  const isRaw = document.kind === "raw";
  // Served only as the original, which some browsers cannot decode: Safari
  // shows HEIC and HEIF, Chromium and Firefox do not.
  const browserDecodedFormat =
    document.mimeType === "image/heic"
      ? "HEIC"
      : document.mimeType === "image/heif"
        ? "HEIF"
        : undefined;
  const caption = isRaw
    ? "RAW image"
    : `${document.mimeType ?? "Image"}${
        document.width && document.height
          ? ` · ${document.width} × ${document.height}`
          : ""
      }`;

  if (state.mode === "busy") {
    return (
      <div class="preview-error" role="alert">
        <h3>Preview is busy</h3>
        <p>The server is making other previews right now.</p>
        <Button
          onClick={() =>
            setState({
              mode: "thumbnail",
              attempt: state.attempt + 1,
              checked: false,
            })
          }
        >
          Try preview again
        </Button>
      </div>
    );
  }

  if (state.mode === "failed" && state.reason === "undecodable") {
    return (
      <div class="preview-error" role="alert">
        <h3>No preview in this browser</h3>
        <p>
          This browser can't display {browserDecodedFormat} images. Download it
          to view.
        </p>
        {downloadUrl && (
          <a class="button button-secondary" href={downloadUrl}>
            <Download size={17} aria-hidden="true" />
            Download image
          </a>
        )}
      </div>
    );
  }

  if (state.mode === "failed") {
    const subject = isRaw ? "this RAW file" : "this image";
    const message =
      state.reason === "too-large"
        ? `The preview of ${subject} is too large to show.`
        : state.reason === "unsupported"
          ? isRaw
            ? "This RAW file has no embedded preview that Crabinet can show."
            : "This image format cannot be previewed."
          : `The preview of ${subject} could not be shown.`;
    return (
      <div class="preview-error" role="alert">
        <h3>No preview available</h3>
        <p>{message} Download the file to view it.</p>
      </div>
    );
  }

  if (state.mode === "checking") {
    return (
      <figure class="image-preview">
        <div class="preview-loading-frame is-loading">
          <LoadingSpinner />
        </div>
      </figure>
    );
  }

  // The toolbar's Open in new tab action covers images, so the image itself
  // is not a second link.
  const source =
    state.mode === "thumbnail" && thumbnailUrl
      ? state.attempt === 0
        ? thumbnailUrl
        : `${thumbnailUrl}-${state.attempt}`
      : originalUrl;
  return (
    <figure class="image-preview">
      <LoadingImage
        src={source}
        alt={`Preview of ${filename}`}
        onError={() => {
          if (state.mode === "thumbnail") {
            setState({
              mode: "checking",
              attempt: state.attempt,
              checked: state.checked,
            });
          } else {
            setState({
              mode: "failed",
              reason: browserDecodedFormat ? "undecodable" : "other",
            });
          }
        }}
      />
      <figcaption>{caption}</figcaption>
    </figure>
  );
}

/**
 * A whole SVG document as an image, from a route that serves it as
 * `image/svg+xml` under the sandboxed preview CSP, beside its source. An
 * `<img>` never runs the document's scripts, loads its external resources,
 * or lets it be interacted with.
 */
function SvgPreview({
  document,
  filename,
  imageUrl,
}: {
  document: PreviewDocument;
  filename: string;
  imageUrl: string;
}) {
  const [mode, setMode] = useState<"image" | "source">("image");
  const [failed, setFailed] = useState(false);
  const imageTab = useRef<HTMLButtonElement>(null);
  const sourceTab = useRef<HTMLButtonElement>(null);
  const chooseMode = (next: "image" | "source") => {
    setMode(next);
    requestAnimationFrame(() =>
      (next === "image" ? imageTab : sourceTab).current?.focus(),
    );
  };
  const handleKeys = (event: JSX.TargetedKeyboardEvent<HTMLButtonElement>) => {
    if (event.key === "ArrowLeft" || event.key === "Home") {
      event.preventDefault();
      chooseMode("image");
    } else if (event.key === "ArrowRight" || event.key === "End") {
      event.preventDefault();
      chooseMode("source");
    }
  };

  return (
    <div class="svg-preview">
      <div class="preview-tabs-row">
        <div class="preview-tabs" role="tablist" aria-label="SVG view">
          <button
            ref={imageTab}
            type="button"
            role="tab"
            id="svg-image-tab"
            aria-controls="svg-image-panel"
            aria-selected={mode === "image"}
            tabIndex={mode === "image" ? 0 : -1}
            onClick={() => chooseMode("image")}
            onKeyDown={handleKeys}
          >
            Image
          </button>
          <button
            ref={sourceTab}
            type="button"
            role="tab"
            id="svg-source-tab"
            aria-controls="svg-source-panel"
            aria-selected={mode === "source"}
            tabIndex={mode === "source" ? 0 : -1}
            onClick={() => chooseMode("source")}
            onKeyDown={handleKeys}
          >
            Source
          </button>
        </div>
        <SecurityNote>
          The image is drawn without running scripts, loading external
          resources, or following links.
        </SecurityNote>
        <CopySourceButton source={document.source} filename={filename} />
      </div>
      {mode === "image" ? (
        <div
          id="svg-image-panel"
          role="tabpanel"
          aria-labelledby="svg-image-tab"
        >
          {failed ? (
            <div class="preview-error" role="alert">
              <h3>No preview available</h3>
              <p>This SVG could not be drawn. Its source is still available.</p>
            </div>
          ) : (
            <figure class="image-preview svg-image">
              <LoadingImage
                src={imageUrl}
                alt={`Preview of ${filename}`}
                onError={() => setFailed(true)}
              />
            </figure>
          )}
        </div>
      ) : (
        <div
          id="svg-source-panel"
          role="tabpanel"
          aria-labelledby="svg-source-tab"
        >
          <SourcePreview document={document} />
        </div>
      )}
    </div>
  );
}

/**
 * The head of an HTML file above the preview limit, as source. When the
 * server reports the file renderable, Crabinet's full-window viewer renders
 * the whole document in the same empty-sandbox iframe as the panel.
 */
function HtmlHeadPreview({
  document,
  renderedViewUrl,
}: {
  document: PreviewDocument;
  /** Crabinet's full-window viewer, never the rendered endpoint itself. */
  renderedViewUrl: string;
}) {
  return (
    <div class="html-preview">
      {document.renderable === true && (
        <div class="preview-tabs-row">
          <p class="preview-tabs-label">Source</p>
          <TooltipLink
            href={renderedViewUrl}
            target="_blank"
            rel="noopener noreferrer"
            label="Open rendered HTML in new tab"
          >
            <ExternalLink size={18} aria-hidden="true" />
          </TooltipLink>
          <SecurityNote>
            Rendered HTML runs in an isolated sandbox. Scripts, forms,
            navigation, storage, popups, and network requests are disabled.
          </SecurityNote>
        </div>
      )}
      <SourcePreview document={document} />
    </div>
  );
}

function HtmlPreview({
  filename,
  source,
  renderedUrl,
  renderedViewUrl,
  sourceUrl,
}: {
  filename: string;
  source: string;
  renderedUrl: string;
  /** Crabinet's full-window viewer, never the rendered endpoint itself. */
  renderedViewUrl: string;
  sourceUrl: string;
}) {
  const [mode, setMode] = useState<"rendered" | "source">("rendered");
  const renderedTab = useRef<HTMLButtonElement>(null);
  const sourceTab = useRef<HTMLButtonElement>(null);
  const chooseMode = (next: "rendered" | "source") => {
    setMode(next);
    requestAnimationFrame(() =>
      (next === "rendered" ? renderedTab : sourceTab).current?.focus(),
    );
  };
  const handleKeys = (event: JSX.TargetedKeyboardEvent<HTMLButtonElement>) => {
    if (event.key === "ArrowLeft" || event.key === "Home") {
      event.preventDefault();
      chooseMode("rendered");
    } else if (event.key === "ArrowRight" || event.key === "End") {
      event.preventDefault();
      chooseMode("source");
    }
  };

  return (
    <div class="html-preview">
      <div class="preview-tabs-row">
        <div class="preview-tabs" role="tablist" aria-label="HTML view">
          <button
            ref={renderedTab}
            type="button"
            role="tab"
            aria-selected={mode === "rendered"}
            tabIndex={mode === "rendered" ? 0 : -1}
            onClick={() => chooseMode("rendered")}
            onKeyDown={handleKeys}
          >
            Rendered
          </button>
          <button
            ref={sourceTab}
            type="button"
            role="tab"
            aria-selected={mode === "source"}
            tabIndex={mode === "source" ? 0 : -1}
            onClick={() => chooseMode("source")}
            onKeyDown={handleKeys}
          >
            Source
          </button>
        </div>
        {/* A top-level document can navigate itself even under a CSP
            sandbox, so rendered HTML opens in Crabinet's own viewer, inside
            the same empty-sandbox iframe. The file toolbar's Open in new tab
            action opens the inert plain-text source. */}
        <TooltipLink
          href={renderedViewUrl}
          target="_blank"
          rel="noopener noreferrer"
          label="Open rendered HTML in new tab"
        >
          <ExternalLink size={18} aria-hidden="true" />
        </TooltipLink>
        <SecurityNote>
          Rendered HTML runs in an isolated sandbox. Scripts, forms, navigation,
          storage, popups, and network requests are disabled.
        </SecurityNote>
        <CopySourceButton source={source} filename={filename} />
      </div>
      <iframe
        class="html-source-frame"
        src={mode === "rendered" ? renderedUrl : sourceUrl}
        sandbox=""
        referrerPolicy="no-referrer"
        title={`${mode === "rendered" ? "Sandboxed HTML preview" : "Inert HTML source"} for ${filename}`}
      />
    </div>
  );
}

type RenderedHtmlViewState =
  | { status: "loading" }
  | { status: "ready" }
  | { status: "not-html" }
  | { status: "too-large" }
  | { status: "error"; error: ApiError };

/**
 * The new-tab view of rendered HTML: the file alone, full-window, inside the
 * same empty-sandbox iframe as its preview. Loading the rendered endpoint as
 * the tab's own document instead would let the page send the tab elsewhere
 * with a link or a meta refresh, which a CSP sandbox does not prevent.
 */
function RenderedHtmlView({
  api,
  navigation,
  shareId,
  path,
  onSessionExpired,
}: {
  api: ApiClient;
  navigation: BrowserNavigation;
  shareId: string;
  path: string;
  onSessionExpired: () => void;
}) {
  const [state, setState] = useState<RenderedHtmlViewState>({
    status: "loading",
  });
  const [refreshKey, setRefreshKey] = useState(0);
  const titleRef = useRef<HTMLHeadingElement>(null);
  const filename = path.split("/").at(-1) ?? path;
  const folder = parentPath(path);

  useEffect(() => {
    const controller = new AbortController();
    setState({ status: "loading" });
    // Checks the file is HTML, and the session still valid, before framing
    // the rendered endpoint.
    api.preview(shareId, path, controller.signal).then(
      (document) => {
        if (controller.signal.aborted) return;
        // The server decides what renders: the whole file streams within
        // its render limit, even when the preview is only a head, and a
        // larger file is refused rather than rendered from its head.
        setState(
          document.kind !== "html_source"
            ? { status: "not-html" }
            : document.renderable === true
              ? { status: "ready" }
              : { status: "too-large" },
        );
      },
      (cause: unknown) => {
        if (controller.signal.aborted || isAborted(cause)) return;
        if (isUnauthorized(cause)) {
          onSessionExpired();
          return;
        }
        setState({ status: "error", error: asApiError(cause) });
      },
    );
    return () => controller.abort();
  }, [api, onSessionExpired, path, refreshKey, shareId]);

  useEffect(() => {
    const timer = window.setTimeout(() => titleRef.current?.focus(), 0);
    return () => window.clearTimeout(timer);
  }, [path]);

  return (
    <div class="rendered-view">
      <header class="rendered-view-header">
        <a
          class="button button-secondary rendered-view-back"
          href={previewRouteUrl(shareId, folder, path)}
          onClick={(event) => {
            event.preventDefault();
            navigation.go({ shareId, path: folder, previewPath: path });
          }}
        >
          <ArrowLeft size={18} aria-hidden="true" />
          Back to folder
        </a>
        <div class="rendered-view-heading">
          <p class="eyebrow">Rendered HTML</p>
          <h1 ref={titleRef} tabIndex={-1}>
            {filename}
          </h1>
          {folder && (
            <p class="preview-path" title={path}>
              in {folder}
            </p>
          )}
        </div>
        <SecurityNote>
          Rendered HTML runs in an isolated sandbox. Scripts, forms, navigation,
          storage, popups, and network requests are disabled.
        </SecurityNote>
      </header>
      <main class="rendered-view-body">
        {state.status === "loading" ? (
          <p class="status-message" role="status" aria-live="polite">
            Loading preview…
          </p>
        ) : state.status === "error" ? (
          <PreviewErrorState
            error={state.error}
            retry={() => setRefreshKey((value) => value + 1)}
          />
        ) : state.status === "not-html" ? (
          <div class="preview-error" role="alert">
            <h2>This file is not HTML</h2>
            <p>Only HTML files open in this view.</p>
          </div>
        ) : state.status === "too-large" ? (
          <div class="preview-error" role="alert">
            <h2>File is too large to render</h2>
            <p>
              Only HTML files within the render limit are rendered. Download the
              file to view it.
            </p>
          </div>
        ) : (
          <iframe
            class="rendered-view-frame"
            src={renderedHtmlPreviewUrl(shareId, path)}
            sandbox=""
            referrerPolicy="no-referrer"
            title={`Sandboxed HTML preview for ${filename}`}
          />
        )}
      </main>
      <TooltipLayer />
    </div>
  );
}

function SourcePreview({ document }: { document: PreviewDocument }) {
  const [wrap, setWrap] = useState(true);
  return (
    <div class="source-preview">
      <TruncationNotice document={document} />
      {document.source === "" ? (
        <p class="preview-empty">This file is empty.</p>
      ) : (document.kind === "code" || document.kind === "svg") &&
        document.language ? (
        <HighlightedCode
          source={document.source}
          language={document.language}
          wrap={wrap}
        />
      ) : (
        <pre
          class={`source-code${wrap ? " source-code-wrap" : ""}`}
          tabIndex={0}
          aria-label="File source"
        >
          <code>{document.source}</code>
        </pre>
      )}
      {document.source !== "" && (
        <label class="preview-options">
          <input
            type="checkbox"
            checked={wrap}
            onChange={(event) => setWrap(event.currentTarget.checked)}
          />
          Wrap lines
        </label>
      )}
    </div>
  );
}

function MarkdownPreview({
  document,
  filename,
  diagram = false,
}: {
  document: PreviewDocument;
  filename: string;
  diagram?: boolean;
}) {
  const [mode, setMode] = useState<"readable" | "source">("readable");
  const readableTab = useRef<HTMLButtonElement>(null);
  const sourceTab = useRef<HTMLButtonElement>(null);

  const chooseMode = (next: "readable" | "source") => {
    setMode(next);
    requestAnimationFrame(() =>
      (next === "readable" ? readableTab : sourceTab).current?.focus(),
    );
  };

  const handleKeys = (event: JSX.TargetedKeyboardEvent<HTMLButtonElement>) => {
    if (event.key === "ArrowLeft" || event.key === "Home") {
      event.preventDefault();
      chooseMode("readable");
    } else if (event.key === "ArrowRight" || event.key === "End") {
      event.preventDefault();
      chooseMode("source");
    }
  };

  return (
    <div class="markdown-preview">
      <div class="preview-tabs-row">
        <div
          class="preview-tabs"
          role="tablist"
          aria-label={diagram ? "Mermaid view" : "Markdown view"}
        >
          <button
            ref={readableTab}
            type="button"
            role="tab"
            id="markdown-readable-tab"
            aria-controls="markdown-readable-panel"
            aria-selected={mode === "readable"}
            tabIndex={mode === "readable" ? 0 : -1}
            onClick={() => chooseMode("readable")}
            onKeyDown={handleKeys}
          >
            {diagram ? "Diagram" : "Readable"}
          </button>
          <button
            ref={sourceTab}
            type="button"
            role="tab"
            id="markdown-source-tab"
            aria-controls="markdown-source-panel"
            aria-selected={mode === "source"}
            tabIndex={mode === "source" ? 0 : -1}
            onClick={() => chooseMode("source")}
            onKeyDown={handleKeys}
          >
            Source
          </button>
        </div>
        <SecurityNote>
          {diagram
            ? "Diagrams cannot open links, load external resources, or access your session."
            : "Document scripts, styles, forms, images, and embeds are not loaded. Diagrams cannot open links or load external resources. Web and email links open in a new tab."}
        </SecurityNote>
        <CopySourceButton source={document.source} filename={filename} />
      </div>
      <TruncationNotice document={document} />
      {mode === "readable" ? (
        <div
          id="markdown-readable-panel"
          role="tabpanel"
          aria-labelledby="markdown-readable-tab"
          tabIndex={0}
        >
          {document.source === "" ? (
            <p class="preview-empty">This file is empty.</p>
          ) : diagram ? (
            document.truncated ? (
              <p class="preview-empty">
                This diagram is too large to render. The Source tab shows the
                available text.
              </p>
            ) : (
              <MermaidDiagram source={document.source} />
            )
          ) : (
            <SafeMarkdown source={document.source} />
          )}
        </div>
      ) : (
        <div
          id="markdown-source-panel"
          role="tabpanel"
          aria-labelledby="markdown-source-tab"
          tabIndex={0}
        >
          <pre
            class="source-code source-code-wrap"
            aria-label={diagram ? "Mermaid source" : "Markdown source"}
          >
            <code>{document.source}</code>
          </pre>
        </div>
      )}
    </div>
  );
}

/** How a preview stays inert, behind an info button instead of a banner. */
function SecurityNote({ children }: { children: string }) {
  return (
    <TooltipButton className="security-note-button" label={children}>
      <Info size={18} aria-hidden="true" />
    </TooltipButton>
  );
}

function CopySourceButton({
  source,
  filename,
}: {
  source: string;
  filename: string;
}) {
  return (
    <CopyPathButton
      value={source}
      label="Copy source"
      className="icon-button preview-tab-action"
      size={18}
      copiedMessage={`Copied the source of ${filename}.`}
      fallbackTitle="Copy source"
      fallbackLabel="Select and copy the source"
    />
  );
}

function PreviewErrorState({
  error,
  retry,
}: {
  error: ApiError;
  retry: () => void;
}) {
  const detail = previewErrorDetail(error);
  return (
    <div class="preview-error" role="alert">
      <h3>{detail.title}</h3>
      <p>{detail.message}</p>
      {detail.retry && <Button onClick={retry}>Try preview again</Button>}
    </div>
  );
}

function previewErrorDetail(error: ApiError): {
  title: string;
  message: string;
  retry: boolean;
} {
  if (error.kind === "not-found") {
    return {
      title: "Preview no longer available",
      message: "The file may have been deleted, moved, or changed.",
      retry: true,
    };
  }
  if (error.code === "preview_too_large" || error.status === 413) {
    return {
      title: "File is too large to preview",
      message: "Download the file to view it with a local application.",
      retry: false,
    };
  }
  if (error.code === "binary_file") {
    return {
      title: "Binary preview is not supported",
      message: "Download the file to open it safely.",
      retry: false,
    };
  }
  if (error.code === "invalid_utf8") {
    return {
      title: "Text encoding is not supported",
      message: "This preview supports valid UTF-8 text only.",
      retry: false,
    };
  }
  if (error.code === "unsupported_entry") {
    return {
      title: "This item cannot be previewed",
      message: "Only regular text files can be previewed.",
      retry: false,
    };
  }
  if (error.kind === "invalid-response") {
    return {
      title: "Preview response was invalid",
      message:
        "The file was not displayed because the server response was unsafe.",
      retry: true,
    };
  }
  return {
    title: "We could not load this preview",
    message: "The file may have changed. Check your connection and try again.",
    retry: true,
  };
}

function DirectoryError({
  error,
  shareId,
  path,
  navigation,
  retry,
}: {
  error: ApiError;
  shareId: string;
  path: string;
  navigation: BrowserNavigation;
  retry: () => void;
}) {
  const missing = error.kind === "not-found";
  return (
    <div class="empty-state" role="alert">
      <h2>
        {missing
          ? "This folder is no longer available"
          : "We could not load this folder"}
      </h2>
      <p>
        {missing
          ? "It may have been moved or deleted."
          : "Check your connection and try again. If the problem continues, contact an administrator."}
      </p>
      <div class="button-row">
        {path !== "" && (
          <Button
            variant="secondary"
            onClick={() => navigation.go({ shareId, path: parentPath(path) })}
          >
            Go to parent folder
          </Button>
        )}
        <Button onClick={retry}>Try again</Button>
      </div>
    </div>
  );
}

function DirectorySkeleton() {
  return (
    <div class="directory-skeleton" aria-hidden="true">
      <span />
      <span />
      <span />
    </div>
  );
}

function EmptyState({ title, detail }: { title: string; detail: string }) {
  return (
    <div class="empty-state">
      <span class="empty-icon" aria-hidden="true">
        <FolderOpen size={28} strokeWidth={1.8} />
      </span>
      <h2>{title}</h2>
      <p>{detail}</p>
    </div>
  );
}

/**
 * Whether a heading's actions should drop their labels. The heading wraps its
 * actions under the title only as a last resort: labelled buttons beside the
 * title, then icon-only buttons beside it, then under it, labelled again if
 * they fit the full width. It is measured rather than guessed from a
 * breakpoint, so each step happens exactly when the previous one no longer
 * fits. `contentKey` re-measures when the title or buttons change without a
 * resize.
 */
function useCompactHeadingActions(contentKey: unknown) {
  const [heading, setHeading] = useState<HTMLElement | null>(null);
  const [compact, setCompact] = useState(false);

  useLayoutEffect(() => {
    if (!heading || typeof ResizeObserver === "undefined") return;
    const title = heading.firstElementChild as HTMLElement | null;
    const actions = heading.querySelector<HTMLElement>(
      ".directory-heading-actions",
    );
    if (!title || !actions) return;
    const measure = () => {
      // Measure both sizes, then restore the class before the browser
      // paints, so nothing flickers.
      const wasCompact = actions.classList.contains("is-compact");
      actions.classList.remove("is-compact");
      const full = actions.scrollWidth;
      actions.classList.add("is-compact");
      const iconsOnly = actions.scrollWidth;
      if (!wasCompact) actions.classList.remove("is-compact");

      const style = getComputedStyle(heading);
      const available =
        heading.clientWidth -
        parseFloat(style.paddingLeft) -
        parseFloat(style.paddingRight);
      const beside =
        title.getBoundingClientRect().width + parseFloat(style.columnGap);
      const fullFitsBeside = beside + full <= available;
      const iconsFitBeside = beside + iconsOnly <= available;
      setCompact(!fullFitsBeside && (iconsFitBeside || full > available));
    };
    measure();
    // The title and buttons also change size without the heading doing so,
    // for example when the web font replaces the fallback.
    const observer = new ResizeObserver(measure);
    observer.observe(heading);
    observer.observe(title);
    observer.observe(actions);
    let active = true;
    void document.fonts?.ready.then(() => {
      if (active) measure();
    });
    return () => {
      active = false;
      observer.disconnect();
    };
  }, [heading, contentKey]);

  return [setHeading, compact] as const;
}

interface SettingsSection {
  id: string;
  label: string;
  icon: typeof Info;
}

/**
 * Settings categories listed in a column of vertical tabs, beside the chosen
 * category's settings. Every panel stays mounted and only the chosen one is
 * shown, so a section can load or report its state while hidden.
 */
function SettingsLayout({
  sections,
  children,
}: {
  sections: SettingsSection[];
  children: (section: string) => preact.ComponentChildren;
}) {
  const [chosen, setChosen] = useState(sections[0]!.id);
  const tabs = useRef<Record<string, HTMLButtonElement | null>>({});
  // A section can disappear, such as Passkeys when the server turns it off.
  const active = sections.some((section) => section.id === chosen)
    ? chosen
    : sections[0]!.id;

  const choose = (id: string) => {
    setChosen(id);
    tabs.current[id]?.focus();
  };

  const handleKeys = (event: JSX.TargetedKeyboardEvent<HTMLButtonElement>) => {
    const index = sections.findIndex((section) => section.id === active);
    const next =
      event.key === "ArrowDown" || event.key === "ArrowRight"
        ? sections[(index + 1) % sections.length]
        : event.key === "ArrowUp" || event.key === "ArrowLeft"
          ? sections[(index - 1 + sections.length) % sections.length]
          : event.key === "Home"
            ? sections[0]
            : event.key === "End"
              ? sections.at(-1)
              : undefined;
    if (!next) return;
    event.preventDefault();
    choose(next.id);
  };

  return (
    <div class="settings-layout">
      <div
        class="settings-nav"
        role="tablist"
        aria-label="Settings categories"
        aria-orientation="vertical"
      >
        {sections.map(({ id, label, icon: Icon }) => (
          <button
            key={id}
            ref={(element) => {
              tabs.current[id] = element;
            }}
            type="button"
            role="tab"
            id={`settings-tab-${id}`}
            aria-controls="settings-panel"
            aria-selected={active === id}
            tabIndex={active === id ? 0 : -1}
            onClick={() => choose(id)}
            onKeyDown={handleKeys}
          >
            <Icon size={18} aria-hidden="true" />
            {label}
          </button>
        ))}
      </div>
      <div
        class="settings-panel"
        id="settings-panel"
        role="tabpanel"
        aria-labelledby={`settings-tab-${active}`}
      >
        {children(active)}
      </div>
    </div>
  );
}

function Notice({
  children,
  tone,
}: {
  children: preact.ComponentChildren;
  tone: "danger" | "warning";
}) {
  return (
    <div
      class={`notice notice-${tone}`}
      role={tone === "danger" ? "alert" : "status"}
    >
      {children}
    </div>
  );
}

function Button({
  busy = false,
  variant = "primary",
  children,
  ...props
}: JSX.ButtonHTMLAttributes<HTMLButtonElement> & {
  busy?: boolean;
  variant?: "primary" | "secondary";
}) {
  return (
    <button
      {...props}
      class={`button button-${variant}`}
      disabled={busy || Boolean(props.disabled)}
      aria-busy={busy || undefined}
    >
      {children}
    </button>
  );
}

function TooltipButton({
  label,
  className,
  children,
  ...props
}: Omit<JSX.ButtonHTMLAttributes<HTMLButtonElement>, "aria-label"> & {
  label: string;
  className?: string;
}) {
  return (
    <button
      {...props}
      class={`icon-button tooltip-action${className ? ` ${className}` : ""}`}
      type={props.type ?? "button"}
      aria-label={label}
      data-tooltip={label}
    >
      {children}
    </button>
  );
}

function TooltipLink({
  label,
  className,
  children,
  ...props
}: Omit<JSX.AnchorHTMLAttributes<HTMLAnchorElement>, "aria-label"> & {
  label: string;
  className?: string;
}) {
  return (
    <a
      {...props}
      class={`icon-button tooltip-action${className ? ` ${className}` : ""}`}
      aria-label={label}
      data-tooltip={label}
    >
      {children}
    </a>
  );
}

/**
 * Downloads a folder as a ZIP. The server walks the whole folder before it
 * answers, so the link first asks it to start the archive (`onDownload`,
 * see `useArchiveDownload`) and shows a refusal (too large, too deep, busy)
 * here instead of navigating to it.
 */
function ArchiveDownloadLink({
  shareId,
  path,
  name,
  checking,
  onDownload,
}: {
  shareId: string;
  path: string;
  name: string;
  checking: boolean;
  onDownload: () => void;
}) {
  return (
    <TooltipLink
      href={archiveUrl(shareId, path)}
      label={`Download ${name} as ZIP`}
      aria-busy={checking || undefined}
      onClick={(event) => {
        // Modified clicks keep the browser's own link behavior.
        if (isModifiedClick(event)) return;
        event.preventDefault();
        if (!checking) onDownload();
      }}
    >
      <FolderDown size={19} aria-hidden="true" />
    </TooltipLink>
  );
}

function itemCount(count: number): string {
  return `${count} ${count === 1 ? "item" : "items"}`;
}

function joinPath(path: string, name: string): string {
  return path ? `${path}/${name}` : name;
}

/**
 * An entry name that, when it must wrap, breaks before its extension rather
 * than inside it ("chime" / ".mp3", not "chime.mp" / "3"). Breaking inside a
 * word stays the last resort for a name with no such point.
 */
function EntryNameText({ name }: { name: string }) {
  const dot = name.lastIndexOf(".");
  if (dot <= 0 || dot === name.length - 1) return <>{name}</>;
  return (
    <>
      {name.slice(0, dot)}
      <wbr />
      {name.slice(dot)}
    </>
  );
}

function breadcrumbItems(path: string): Array<{ name: string; path: string }> {
  const segments = path.split("/").filter(Boolean);
  return segments.map((name, index) => ({
    name,
    path: segments.slice(0, index + 1).join("/"),
  }));
}

function formatSize(size: number | undefined): string {
  if (size === undefined) return "—";
  if (size < 1_000) return `${size} B`;
  if (size < 1_000_000) return `${(size / 1_000).toFixed(1)} kB`;
  if (size < 1_000_000_000) return `${(size / 1_000_000).toFixed(1)} MB`;
  return `${(size / 1_000_000_000).toFixed(1)} GB`;
}

function previewTypeLabel(
  document: PreviewDocument | undefined,
  filename: string,
): string {
  if (document?.kind === "image") return document.mimeType ?? "Image";
  if (document?.kind === "pdf") return "PDF";
  if (document?.kind === "raw") return "RAW image";
  if (document?.kind === "audio") return document.mimeType ?? "Audio";
  if (document?.kind === "video") return document.mimeType ?? "Video";
  if (document?.kind === "markdown_source") return "Markdown";
  if (document?.kind === "html_source") return "HTML";
  if (document?.kind === "svg") return "SVG image";
  if (document?.kind === "code") {
    const language = document.language;
    if (!language) return "Code";
    const displayNames: Record<string, string> = {
      c: "C",
      cpp: "C++",
      css: "CSS",
      html: "HTML",
      javascript: "JavaScript",
      json: "JSON",
      jsx: "JSX",
      markdown: "Markdown",
      php: "PHP",
      shell: "Shell script",
      shellscript: "Shell script",
      sql: "SQL",
      toml: "TOML",
      tsx: "TSX",
      typescript: "TypeScript",
      xml: "XML",
      yaml: "YAML",
    };
    return displayNames[language] ?? capitalize(language);
  }
  if (document?.kind === "text") return "Plain text";

  const extension = filename.match(/\.([^.]+)$/)?.[1];
  return extension ? `${extension.toUpperCase()} file` : "File";
}

function capitalize(value: string): string {
  return value.length === 0 ? value : value[0]!.toUpperCase() + value.slice(1);
}

function formatTimestamp(milliseconds: number | undefined): string {
  if (milliseconds === undefined) return "Unavailable";
  const date = new Date(milliseconds);
  if (Number.isNaN(date.valueOf())) return "Unavailable";
  return new Intl.DateTimeFormat(undefined, {
    dateStyle: "medium",
    timeStyle: "short",
  }).format(date);
}

function mergeEntries(
  current: DirectoryEntry[],
  next: DirectoryEntry[],
): DirectoryEntry[] {
  const seen = new Set(
    current.map((entry) => `${entry.kind}\u0000${entry.name}`),
  );
  return current.concat(
    next.filter((entry) => {
      const key = `${entry.kind}\u0000${entry.name}`;
      if (seen.has(key)) return false;
      seen.add(key);
      return true;
    }),
  );
}

function isUnauthorized(error: unknown): boolean {
  return error instanceof ApiError && error.kind === "unauthorized";
}

function isAborted(error: unknown): boolean {
  return (
    (error instanceof ApiError && error.kind === "aborted") ||
    (error instanceof DOMException && error.name === "AbortError")
  );
}

function asApiError(error: unknown): ApiError {
  return error instanceof ApiError
    ? error
    : new ApiError("network", "The request could not be completed", {
        retryable: true,
      });
}

/** A machine-readable date for `<time>`, or nothing when out of range. */
function isoTimestamp(milliseconds: number): string | undefined {
  const date = new Date(milliseconds);
  return Number.isNaN(date.valueOf()) ? undefined : date.toISOString();
}
