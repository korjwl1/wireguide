<script>
 import { modal, backdrop } from './lib/modal.js';
  import { loadSettings, settingsErrors } from './stores/settings.js';
  import { connectedTunnelNames, tunnelState } from './lib/tunnel-state.js';
  import { onMount, onDestroy } from 'svelte';
  import { Events } from '@wailsio/runtime';
  import TunnelList from './lib/TunnelList.svelte';
  import TunnelDetail from './lib/TunnelDetail.svelte';
  import ConflictWarning from './lib/ConflictWarning.svelte';
  let ConfigEditor;
  let editorModule;
  async function loadEditor() {
    const loaded = await (editorModule ||= import('./lib/ConfigEditor.svelte').catch(error => {
      editorModule = null;
      throw error;
    }));
    ConfigEditor = loaded.default;
  }
  import Settings from './lib/Settings.svelte';
  import LogViewer from './lib/LogViewer.svelte';
  import History from './lib/History.svelte';
  import DNSLeakTest from './lib/DNSLeakTest.svelte';
  import RouteVisualization from './lib/RouteVisualization.svelte';
  import StatsDashboard from './lib/StatsDashboard.svelte';
  import UpdateNotice from './lib/UpdateNotice.svelte';
  import { tunnels, selectedTunnel, refreshTunnels, refreshStatus, subscribeToEvents, unsubscribe, initialLoad, connectionStatus } from './stores/tunnels.js';
  import { applyTheme, initThemeWatcher } from './stores/theme.js';
  import { startLogListener, stopLogListener } from './stores/logs.js';
  import { startAutomationPolling, stopAutomationPolling, refreshAutomationPreview, refreshAutomationStatus, setAutomationWindowVisible } from './stores/automation.js';
  import { compactList, listSort, listActiveOnTop, listPaneWidth, saveListPrefs, LIST_PANE_MIN, LIST_PANE_MAX, LIST_PANE_DEFAULT } from './stores/ui.js';
  import { errText } from './lib/errors.js';
  import { createEventScope } from './lib/event-scope.js';
  import { joinNotes } from './lib/toast-notes.js';
  import { uniqueImportName, fileBase64, checkImportSize, warningText, importedToast, MAX_CONFIG_BYTES, MAX_ZIP_BYTES, MAX_QR_BYTES } from './lib/imports.js';
  import { t, setLanguage, detectLanguage } from './i18n/index.js';
  import { TunnelService } from '../bindings/github.com/korjwl1/wireguide/internal/app';
  import Icon from './lib/Icon.svelte';

  // View state
  let currentView = 'tunnels'; // 'tunnels' | 'history' | 'dnsleak' | 'routes' | 'logs'


  // Modal state
  let showEditor = false;
  let showSettings = false;
  let showConflictWarning = false;
  let showZipResult = false;
  let zipResults = [];
  let conflictList = [];
  let pendingConnectName = '';
  let editName = '';
  let editorContent = '';
  let editorOriginalName = ''; // preserved across bind updates for rename detection
  let editorErrors = [];
  let toast = '';
  let toastTimer = null;
  let updateInfo = null;
  // updateState mirrors GetUpdateState() — brew detection + persisted
  // last-checked timestamp. Loaded once at startup; refreshed by the
  // Settings → About "Check now" flow.
  let updateState = null;
  let stopThemeWatcher;
  const appEvents = createEventScope((...args) => Events.On(...args), error => {
    if (!appEvents.disposed) showToast(errText(error));
  });
  let criticalErrors = []; // array of { where, detail, at } — shown as a persistent banner

  // App-level ESC handler: close the editor modal. ConfigEditor wraps
  // a CodeMirror instance whose own keymaps may handle ESC for things
  // like closing autocomplete dropdowns; we register in CAPTURE phase
  // so we close the modal as soon as the editor isn't doing something
  // else with ESC. stopPropagation prevents CodeMirror from also
  // running its handler when we've decided to close.
  function appEscHandler(e) {
    if (e.key !== 'Escape') return;
    if (showEditor) {
      showEditor = false;
      e.preventDefault();
      e.stopPropagation();
    }
  }
  if (typeof window !== 'undefined') {
    window.addEventListener('keydown', appEscHandler, { capture: true });
    onDestroy(() => window.removeEventListener('keydown', appEscHandler, { capture: true }));
  }

  // Apply the settings-derived global UI state (theme, language, and the
  // list view stores). Reused on launch and whenever config.json changes
  // externally (the CLI) — every set is idempotent, so re-applying our own
  // writes is harmless.
  async function applySettingsToUI() {
    const s = await loadSettings(TunnelService);
    applyTheme(s?.theme || 'system');
    compactList.set(s?.compact_list ?? false);
    listSort.set(s?.list_sort || 'name_asc');
    listActiveOnTop.set(s?.list_active_on_top ?? true);
    listPaneWidth.set(s?.list_pane_width || LIST_PANE_DEFAULT);
    // Apply persisted language. 'auto' means "follow OS locale" — we
    // resolve that via detectLanguage(). Without this, launching the
    // app always showed the detected language even if the user had
    // explicitly picked Korean before.
    const lang = s?.language || 'auto';
    setLanguage(lang === 'auto' ? detectLanguage() : lang);
  }

  onMount(() => {
    stopThemeWatcher = initThemeWatcher();
    startLogListener();
    subscribeToEvents();
    registerAppEvents();
    startAutomationPolling(TunnelService);
    initialize().catch(error => {
      if (!appEvents.disposed) showToast(errText(error));
    });
  });

  async function initialize() {
    // Load and apply saved theme before loading other data.
    // applyTheme sets the data-theme attribute AND the resolvedTheme store
    // that CodeMirror subscribes to for its own light/dark swap.
    try {
      await applySettingsToUI();
    } catch (e) {
      applyTheme('system');
    }
    if (appEvents.disposed) return;
    await initialLoad(TunnelService);
    if (appEvents.disposed) return;
    // Refresh status once on launch — the helper's eventLoop only
    // BROADCASTS on diff, so a fresh GUI subscriber connecting to a
    // long-running helper would otherwise see no status events
    // until the next state change. Without this, the tray and detail
    // pane lie about connection state for an unbounded window.
    try {
      await refreshStatus(TunnelService);
    } catch (_) {
      /* helper may be mid-restart; status will arrive via events */
    }

    try {
      updateState = await TunnelService.GetUpdateState();
    } catch (_) { /* GetUpdateState is best-effort UI hint */ }
  }

  // Register synchronously so backend events cannot be lost while startup
  // RPCs are pending. The scope owns every listener until component teardown.
  function registerAppEvents() {
    appEvents.on('status', (event) => refreshAutomationStatus(event.data));
    for (const event of ['config_changed', 'tunnels_changed', 'settings_changed', 'automation_changed']) {
      appEvents.on(event, () => refreshAutomationPreview());
    }
    // Update notifications now come from the Go-side scheduler via the
    // 'update-available' Wails event (see internal/update/scheduler.go).
    // The scheduler handles cadence (24h ±10%), jitter, ETag caching,
    // and dev-build skip — none of which the launch-only check we used
    // to do here could provide. See research-update-patterns for the
    // rationale (wireguard-windows, VS Code, Obsidian cadences).
    appEvents.on('update-available', (event) => {
      const info = event.data || {};
      if (!info?.available) return;
      // Backend already filters out dismissed + already-notified versions
      // (see scheduler.maybeNotify), so every emit here is a fresh
      // banner the user should see.
      updateInfo = info;
    });

    // Wails v3 native file drop — HTML5 dragdrop doesn't work in WebKit.
    // Event payload: { files: string[], details: {...} }
    appEvents.on('files-dropped', async (event) => {
      const payload = event.data || {};
      const paths = payload.files || [];
      for (const path of paths) {
        const lower = path.toLowerCase();
        if (lower.endsWith('.conf')) {
          await importFromPath(path);
        } else if (lower.endsWith('.zip')) {
          await importZipFromPath(path);
        } else if (/\.(png|jpe?g|webp)$/.test(lower)) {
          await importQRFromPath(path);
        } else {
          showToast($t('app.supported_imports'));
        }
      }
    });

    // Helper health events (crash detection)
    appEvents.on('helper', (event) => {
      const { alive, message } = event.data || {};
      if (!alive) {
        showToast('⚠ ' + (message || $t('app.helper_disconnected')));
      } else {
        showToast($t('app.helper_reconnected'));
      }
    });

    // Helper reset — the GUI's IPC client was swapped after a helper
    // restart. Local caches may be stale; re-fetch everything AND
    // close any in-flight modals whose state references something
    // the new helper may not have. ConflictWarning's pendingConnectName
    // for instance can point at a tunnel the helper just lost.
    appEvents.on('helper_reset', async () => {
      showConflictWarning = false;
      conflictList = [];
      pendingConnectName = '';
      // Critical errors from the OLD helper are no longer relevant —
      // the new helper started clean. Clearing here prevents stale
      // banners from staying visible after a recovery.
      criticalErrors = [];
      await initialLoad(TunnelService);
      await refreshStatus(TunnelService);
      refreshAutomationPreview();
    });

    // The helper owns automation; the GUI only reports SSID transitions.
    // Active or pending tunnel intent keeps the helper alive without a GUI.
    // The Automation status strip and the tunnel chips show the network
    // and the verdict; refresh them now rather than at the next poll.
    appEvents.on('wifi_ssid', (event) => {
      refreshAutomationPreview();
      const { new_ssid } = event.data || {};
      if (new_ssid) showToast(`Wi-Fi: ${new_ssid}`);
    });

    // Close-to-tray hides the window without necessarily changing
    // document.visibilityState; pause the automation poll while hidden.
    appEvents.on('window_visibility', (event) => {
      setAutomationWindowVisible(event.data?.visible !== false);
    });

    // Helper auto-connected a tunnel via automation rules.
    // EventStatus broadcast handles tunnel state/status update within 1s.
    // Apply firewall settings here (same as after manual connect) and say
    // which tunnel it was; the native notification covers a hidden window.
    appEvents.on('auto_connected', async () => {
      refreshAutomationPreview();
      await applyFirewallSettings();
    });

    // The tray found conflicts for a tunnel it was asked to connect and
    // cannot show the warning itself; run the normal connect flow here,
    // which re-checks and shows the dialog.
    appEvents.on('connect_request', (event) => {
      const name = event.data?.tunnel_name;
      // A conflict dialog already open belongs to another request; replacing
      // its target would connect a tunnel the user did not confirm.
      if (name && !showConflictWarning) doConnect(name);
    });

    appEvents.on('automation_skipped', (event) => {
      const { tunnel_name, reason } = event.data || {};
      if (reason === 'lan_overlap') {
        showToast($t('app.automation_lan_overlap', { name: tunnel_name || 'Tunnel' }), 10000);
      }
    });

    // The helper tore a tunnel down on its own (routing-loop watchdog).
    // It won't come back by itself, so say why it went down.
    appEvents.on('recovery_warning', event => {
      const {tunnel_name, detail} = event.data || {};
      showToast($t('app.recovery_warning', {name: tunnel_name || $t('app.tunnel')}) + ': ' + (detail || ''), 10000);
    });
    appEvents.on('forced_disconnect', (event) => {
      const { tunnel_name, reason } = event.data || {};
      showToast($t('app.forced_disconnect', {name: tunnel_name || $t('app.tunnel'), reason: reason || $t('app.helper_forced')}), 10000);
    });

    // External config.json / tunnel-file changes (the CLI) — reflect them
    // in the running GUI so it never sits on stale state.
    appEvents.on('config_changed', () => {
      applySettingsToUI().catch(() => {});
    });
    appEvents.on('tunnels_changed', () => {
      refreshTunnels(TunnelService).catch(() => {});
    });

    // Critical helper-side failures (background goroutine exceeded its
    // restart budget). Show as a persistent banner — these mean some
    // helper subsystem (status broadcast, latency probe, wifi rules)
    // is permanently dead and the user should restart the helper.
    appEvents.on('critical_error', (event) => {
      const { where, detail } = event.data || {};
      const next = [...criticalErrors, {
        where: where || 'unknown',
        detail: detail || '',
        at: new Date().toLocaleTimeString(),
      }];
      // Cap at the 5 most recent entries. A storm of helper goSafe
      // give-ups (e.g. multiple loops failing on a shared dependency)
      // would otherwise fill the screen with banners and freeze the UI.
      criticalErrors = next.slice(-5);
    });
  }

  onDestroy(() => {
    appEvents.dispose();
    stopThemeWatcher?.();
    unsubscribe();
    stopLogListener();
    stopAutomationPolling();
    if (toastTimer) clearTimeout(toastTimer);
  });

  function dismissCriticalError(idx) {
    criticalErrors = criticalErrors.filter((_, i) => i !== idx);
  }

  function showToast(msg, ms = 3000) {
    if (toastTimer) clearTimeout(toastTimer);
    toast = msg;
    toastTimer = setTimeout(() => { toast = ''; toastTimer = null; }, ms);
  }

  // Success toast for a single-config import, with any shared-Address note.
  function showImported(name, info) {
    const { text, ms } = importedToast(name, info?.warnings, $t);
    showToast(text, ms);
  }

  function uniqueName(baseName) {
    return uniqueImportName(baseName, name => TunnelService.TunnelExists(name));
  }

  // Show zip import result modal.
  function showZipResults(results) {
    zipResults = results;
    showZipResult = true;
    if (results.some(r => !r.error)) {
      refreshTunnels(TunnelService);
    }
  }

  // Import a .zip from a filesystem path (used by native file drop).
  async function importZipFromPath(path) {
    try {
      const results = await TunnelService.ImportZip(path);
      showZipResults(results);
    } catch (e) {
      showToast($t('app.import_failed') + ': ' + errText(e));
    }
  }

  // Browser file-picker payloads cross the Wails bridge as base64.
  async function importZipFromFile(file) {
    if (!file) return;
    try {
      const data = await fileBase64(file, MAX_ZIP_BYTES);
      const results = await TunnelService.ImportZipData(data);
      showZipResults(results);
    } catch (e) {
      showToast($t('app.import_failed') + ': ' + errText(e));
    }
  }

  // Import from a file path (used by native file drop).
  async function importFromPath(path) {
    try {
      const content = await TunnelService.ReadFile(path);
      const errors = await TunnelService.ValidateConfig(content);
      if (errors && errors.length > 0) {
        showToast($t('app.invalid_config') + ': ' + errors[0]);
        return;
      }
      const baseName = await TunnelService.BaseName(path);
      const name = await uniqueName(baseName);
      const info = await TunnelService.ImportConfig(name, content);
      showImported(name, info);
      await refreshTunnels(TunnelService);
    } catch (e) {
      showToast($t('app.import_failed') + ': ' + errText(e));
    }
  }

  // Import a QR-coded WireGuard config from an image at a filesystem path
  // (native file drop). Backend reads the file directly so we don't have to
  // shuttle the bytes through JS for the common drop path.
  async function importQRFromPath(path) {
    try {
      const baseName = await TunnelService.BaseName(path);
      const name = await uniqueName(baseName || 'tunnel');
      const info = await TunnelService.ImportQRFromPath(path, name);
      showImported(name, info);
      await refreshTunnels(TunnelService);
    } catch (e) {
      showToast($t('app.qr_import_failed') + ': ' + errText(e));
    }
  }

  // Import a QR image supplied by the browser file picker.
  async function importQRFromFile(file) {
    if (!file) return;
    try {
      const data = await fileBase64(file, MAX_QR_BYTES);
      const baseName = file.name.replace(/\.[^.]+$/, '') || 'tunnel';
      const name = await uniqueName(baseName);
      const info = await TunnelService.ImportQRFromBytes(data, name);
      showImported(name, info);
      await refreshTunnels(TunnelService);
    } catch (e) {
      showToast($t('app.qr_import_failed') + ': ' + errText(e));
    }
  }

  // Import from a browser File object (used by file picker button).
  async function importFile(file) {
    if (!file) return;
    const baseName = file.name.replace(/\.conf$/i, '');
    try {
      checkImportSize(file, MAX_CONFIG_BYTES);
      const content = await file.text();
      const errors = await TunnelService.ValidateConfig(content);
      if (errors && errors.length > 0) {
        showToast($t('app.invalid_config') + ': ' + errors[0]);
        return;
      }
      const name = await uniqueName(baseName);
      const info = await TunnelService.ImportConfig(name, content);
      showImported(name, info);
      await refreshTunnels(TunnelService);
    } catch (e) {
      showToast($t('app.import_failed') + ': ' + errText(e));
    }
  }

  // Drag-resize of the tunnel-list column. Listeners are attached to
  // window only for the duration of a drag (added on mousedown, removed
  // on mouseup) so no window listener leaks across renders.
  let resizing = false;
  let resizeStartX = 0;
  let resizeStartW = 0;
  function onResizeMove(e) {
    if (!resizing) return;
    const w = Math.min(LIST_PANE_MAX, Math.max(LIST_PANE_MIN, resizeStartW + (e.clientX - resizeStartX)));
    listPaneWidth.set(w);
  }
  function onResizeEnd() {
    if (!resizing) return;
    resizing = false;
    document.body.style.cursor = '';
    document.body.style.userSelect = '';
    window.removeEventListener('mousemove', onResizeMove);
    window.removeEventListener('mouseup', onResizeEnd);
    saveListPrefs();
  }
  function onResizeStart(e) {
    e.preventDefault();
    resizing = true;
    resizeStartX = e.clientX;
    resizeStartW = $listPaneWidth;
    document.body.style.cursor = 'col-resize';
    document.body.style.userSelect = 'none';
    window.addEventListener('mousemove', onResizeMove);
    window.addEventListener('mouseup', onResizeEnd);
  }
  function onResizeReset() {
    // Double-click the handle to reset to the default width.
    listPaneWidth.set(LIST_PANE_DEFAULT);
    saveListPrefs();
  }
  onDestroy(onResizeEnd);

  async function handleImportOpen() {
    // Directly open the native file picker — no modal needed.
    const input = document.createElement('input');
    input.type = 'file';
    input.accept = '.conf,.zip,.png,.jpg,.jpeg,.webp';
    input.onchange = async (e) => {
      const file = e.target.files[0];
      if (!file) return;
      const lower = file.name.toLowerCase();
      if (lower.endsWith('.zip')) {
        await importZipFromFile(file);
      } else if (/\.(png|jpe?g|webp)$/.test(lower)) {
        await importQRFromFile(file);
      } else {
        await importFile(file);
      }
    };
    input.click();
  }

  let editorIsNew = false;
  // A file change in the watch folder overwrites edits to such a tunnel.
  $: editorFolderManaged = !editorIsNew && ($tunnels || []).some(x => x.name === editorOriginalName && x.folder_managed);

  async function handleNewTunnelOpen() {
    const myGen = ++editGen;
    try {
      await loadEditor();
      if (myGen !== editGen || appEvents.disposed) return;
      editName = '';
      editorContent = '';
      editorErrors = [];
      editorIsNew = true;
      showEditor = true;
    } catch (err) {
      if (myGen !== editGen || appEvents.disposed) return;
      showToast($t('app.edit_failed') + ': ' + errText(err));
    }
  }

  // editGen serializes rapid Edit clicks: a slow GetConfigText for
  // tunnel A that resolves AFTER the user has clicked Edit on tunnel
  // B would otherwise overwrite editorContent with A's content while
  // editorOriginalName already points at B — leading to RenameTunnel
  // being called against the wrong tunnel on save.
  let editGen = 0;
  async function handleEdit(e) {
    const myGen = ++editGen;
    const name = e.detail;
    try {
      const [content] = await Promise.all([TunnelService.GetConfigText(name), loadEditor()]);
      // If a newer Edit click arrived while we were awaiting, drop
      // this stale resolution.
      if (myGen !== editGen || appEvents.disposed) return;
      editName = name;
      editorOriginalName = name;
      editorContent = content;
      editorErrors = [];
      editorIsNew = false;
      showEditor = true;
    } catch (err) {
      if (myGen !== editGen || appEvents.disposed) return;
      // Surface the failure as a toast so the user knows why the
      // editor didn't open. Silently console.error'ing left them
      // clicking Edit repeatedly with no feedback.
      showToast($t('app.edit_failed') + ': ' + errText(err));
    }
  }

  async function doSave(e) {
    const { name: saveName, content: saveContent } = e.detail;
    // Capture editor state into locals at the top of doSave —
    // editorOriginalName and editorIsNew are reset by handleEdit on every
    // Edit click, and an Edit on a *different* tunnel arriving while
    // UpdateConfig is in flight would otherwise make the rollback rename to
    // the wrong target.
    const originalName = editorOriginalName;
    const isNew = editorIsNew;
    editorErrors = [];

    if (!saveName) {
      editorErrors = [$t('editor.name_required')];
      return;
    }

    // Notes from this save (automation-rules warnings, shared Address) go
    // into one toast so a later note cannot replace an earlier one.
    const notes = [];
    const rulesNote = (result) => result?.warning ? $t('app.profile_rules_warning') + ': ' + result.warning : '';
    try {
      const errors = await TunnelService.ValidateConfig(saveContent);
      if (errors && errors.length > 0) {
        editorErrors = errors;
        return;
      }
      if (isNew) {
        const info = await TunnelService.ImportConfig(saveName, saveContent);
        notes.push(warningText(info?.warnings, $t));
      } else {
        const renamed = saveName !== originalName;
        if (renamed) {
          notes.push(rulesNote(await TunnelService.RenameTunnel(originalName, saveName)));
        }
        try {
          // Returns the shared-Address note only when the edit changed the
          // Address; otherwise the editor's lint is the reminder.
          notes.push(warningText(await TunnelService.UpdateConfig(saveName, saveContent), $t));
        } catch (err) {
          // UpdateConfig failed AFTER the rename succeeded. Roll
          // the rename back so the file system matches the user's
          // mental model. If rollback itself fails (e.g. the
          // original name now collides with another freshly-imported
          // tunnel), surface BOTH errors so the user understands the
          // genuinely-broken state.
          if (renamed) {
            try {
              notes.push(rulesNote(await TunnelService.RenameTunnel(saveName, originalName)));
            } catch (rollbackErr) {
              notes.push($t('app.rename_rollback_failed') + ': ' + errText(rollbackErr));
            }
          }
          throw err;
        }
        if (renamed) {
          selectedTunnel.update(sel => sel ? { ...sel, name: saveName } : sel);
        }
      }
      showEditor = false;
      await refreshTunnels(TunnelService);
    } catch (err) {
      editorErrors = [errText(err)];
    } finally {
      const text = joinNotes(notes);
      if (text) showToast(text, 10000);
    }
  }

  async function handleRefresh() {
    await refreshTunnels(TunnelService);
  }

  async function handleExport(e) {
    const name = e.detail;
    try {
      const path = await TunnelService.ExportTunnel(name);
      if (path) {
        showToast($t('app.exported', {path}));
      }
    } catch (err) {
      showToast($t('app.export_failed') + ': ' + err.toString());
    }
  }

  // Apply kill switch and DNS protection based on saved settings.
  // Called after any successful connect (manual or auto).
  async function applyFirewallSettings() {
    try {
      const s = await loadSettings(TunnelService);
      if (s?.kill_switch) await TunnelService.SetKillSwitch(true);
      if (s?.dns_protection) await TunnelService.SetDNSProtection(true);
    } catch (e) {
      console.warn('auto-apply firewall settings failed:', e);
    }
  }

  // Actually perform the connect RPC (after all warnings have been resolved).
  async function doConnectFinal(name) {
    try {
      await TunnelService.Connect(name);
      await refreshTunnels(TunnelService);
      await refreshStatus(TunnelService);
      await applyFirewallSettings();
    } catch (e) {
      showToast($t('app.connect_failed') + ': ' + errText(e));
    }
  }

  // Check for routing conflicts before connecting. If conflicts exist, show
  // the ConflictWarning dialog; otherwise proceed directly.
  async function doConnect(name) {
    try {
      const conflicts = await TunnelService.CheckConflicts(name);
      if (conflicts && conflicts.length > 0) {
        conflictList = conflicts;
        pendingConnectName = name;
        showConflictWarning = true;
        return;
      }
    } catch (e) {
      // Non-fatal — if the conflict check itself fails, proceed anyway.
      console.warn('conflict check failed:', e);
    }
    await doConnectFinal(name);
  }

  async function handleConflictProceed() {
    showConflictWarning = false;
    await doConnectFinal(pendingConnectName);
  }

  // Address conflict: disconnect the other tunnel(s) sharing this Address,
  // then connect. Explicit user choice only; nothing is automatic.
  async function handleConflictDisconnectProceed(e) {
    const names = e.detail?.names || [];
    const target = pendingConnectName;
    showConflictWarning = false;
    try {
      await TunnelService.DisconnectTunnels(names);
    } catch (err) {
      // Some tunnels may have gone down before the failure; doConnectFinal
      // refreshes on the success path, so only this path refreshes here.
      showToast($t('conflict.disconnect_failed', { error: errText(err) }));
      await refreshTunnels(TunnelService);
      await refreshStatus(TunnelService);
      return;
    } finally {
      conflictList = [];
      pendingConnectName = '';
    }
    await doConnectFinal(target);
  }

  function handleConflictCancel() {
    showConflictWarning = false;
    conflictList = [];
  }

  async function handleConnect(e) {
    const { name } = e.detail;
    await doConnect(name);
  }

  async function handleUpdate() {
    try {
      await TunnelService.RunUpdate(updateInfo);
    } catch (e) {
      showToast($t('update.install_failed') + ': ' + (e?.message || e));
      // Rethrow: modal-context callers (Settings → About, the banner)
      // render the failure inline — a toast alone can sit underneath an
      // open modal where it is never seen.
      throw e;
    }
  }

  async function handleDismissUpdate(version) {
    try {
      await TunnelService.DismissUpdate(version);
    } catch (_) { /* dismissal is best-effort */ }
    updateInfo = null;
  }
</script>

<!-- The `$: $locale` subscription in the script block lets every `$t(...)`
     call inside this template re-evaluate on language change. Modals are
     separate components mounted conditionally below; they pick up the new
     language on their next open (deliberate — otherwise changing language
     mid-interaction would destroy the modal). -->
<div class="app" class:modal-open={showSettings || showEditor || showConflictWarning || showZipResult} data-file-drop-target={!(showSettings || showEditor || showConflictWarning || showZipResult) && currentView === 'tunnels' ? true : undefined}>
  <!-- Wails adds .file-drop-target-active class to .app when dragging files.
       We only render the overlay when drop-target is actually active — i.e.
       on the tunnels view with no modal open — so it can never steal clicks
       from modals. The data-file-drop-target attribute above also removes
       the drop affordance entirely in those states so Wails doesn't even
       detect the drag. -->
  {#if currentView === 'tunnels' && !(showSettings || showEditor || showConflictWarning || showZipResult)}
    <div class="drop-overlay">
      <div class="drop-overlay-content">
        <div class="drop-icon">
          <Icon name="download" size={40} strokeWidth={1.5} />
        </div>
        <div class="drop-text">{$t('tunnel.drop_overlay')}</div>
      </div>
    </div>
  {/if}

  {#if toast}
    <div class="toast">{toast}</div>
  {/if}

  {#if criticalErrors.length > 0}
    <div class="critical-banner" role="alert">
      <div class="critical-banner-title">⚠ {$t('app.helper_subsystem_failure')}</div>
      {#each criticalErrors as e, i}
        <div class="critical-banner-row">
          <span class="critical-banner-where">{e.where === 'Helper connection' ? $t('settings.section_connection') : e.where}</span>
          <span class="critical-banner-detail">{e.where === 'Helper connection' ? $t('app.helper_disconnected') : e.detail}</span>
          <span class="critical-banner-time">{e.at}</span>
          <button class="critical-banner-close" on:click={() => dismissCriticalError(i)} aria-label={$t('app.dismiss')}>×</button>
        </div>
      {/each}
      <div class="critical-banner-hint">{$t('app.helper_restart_hint')}</div>
    </div>
  {/if}

  {#if !showSettings && Object.keys($settingsErrors).length > 0}
    <div class="critical-banner" role="alert">
      <span>{$t('settings.save_failed')}</span>
      <button class="btn btn-secondary" on:click={() => showSettings = true}>{$t('nav.settings')}</button>
    </div>
  {/if}

  <div class="layout">
    <nav class="sidebar">
      <div class="brand-area">
        <img class="brand-mark" src="/wireguide.svg" alt="WireGuide" width="38" height="38" />
        <div class="brand-text">
          <span class="brand-name">WireGuide</span>
          <span class="brand-tagline">WireGuard VPN</span>
        </div>
      </div>

      <div class="nav-group">
        <button class="nav-item" class:active={currentView === 'tunnels'} on:click={() => currentView = 'tunnels'}>
          <span class="nav-icon-box">
            <Icon name="shield" size={15} strokeWidth={2} />
          </span>
          <span class="nav-label">{$t('nav.tunnels')}</span>
          {#if connectedTunnelNames($connectionStatus).length > 0}
            <span class="nav-badge">{connectedTunnelNames($connectionStatus).length}</span>
          {/if}
        </button>
        <button class="nav-item" class:active={currentView === 'history'} on:click={() => currentView = 'history'}>
          <span class="nav-icon-box">
            <Icon name="clock" size={15} strokeWidth={2} />
          </span>
          <span class="nav-label">{$t('nav.history')}</span>
        </button>
      </div>

      <div class="nav-group">
        <span class="nav-group-label">{$t('nav.tools')}</span>
        <button class="nav-item" class:active={currentView === 'dnsleak'} on:click={() => currentView = 'dnsleak'}>
          <span class="nav-icon-box">
            <Icon name="activity" size={15} strokeWidth={2} />
          </span>
          <span class="nav-label">{$t('tools.tab_dns_leak')}</span>
        </button>
        <button class="nav-item" class:active={currentView === 'routes'} on:click={() => currentView = 'routes'}>
          <span class="nav-icon-box">
            <Icon name="network" size={15} strokeWidth={2} />
          </span>
          <span class="nav-label">{$t('tools.tab_routes')}</span>
        </button>
        <button class="nav-item" class:active={currentView === 'logs'} on:click={() => currentView = 'logs'}>
          <span class="nav-icon-box">
            <Icon name="terminal" size={15} strokeWidth={2} />
          </span>
          <span class="nav-label">{$t('nav.logs')}</span>
        </button>
      </div>

      <div class="nav-spacer"></div>

      <div class="nav-footer">
        <button class="nav-item" on:click={() => showSettings = true}>
          <span class="nav-icon-box">
            <Icon name="settings" size={15} strokeWidth={2} />
          </span>
          <span class="nav-label">{$t('nav.settings')}</span>
        </button>
      </div>
    </nav>

    <!-- Main content -->
    <div class="main-content">
      <UpdateNotice
        {updateInfo}
        onInstall={handleUpdate}
        onDismiss={handleDismissUpdate} />

      {#if currentView === 'tunnels'}
        <div class="tunnels-view">
          <div class="tunnel-list-pane" style="width: {$listPaneWidth}px;">
            <TunnelList on:import={handleImportOpen} on:new={handleNewTunnelOpen} />
          </div>
          <div class="pane-resizer" class:resizing
            on:mousedown={onResizeStart} on:dblclick={onResizeReset}
            role="slider" aria-label={$t('settings.list_width')} tabindex="0" aria-orientation="vertical" aria-valuemin={LIST_PANE_MIN} aria-valuemax={LIST_PANE_MAX} aria-valuenow={$listPaneWidth}
            on:keydown={(e) => {
              if (e.key === 'ArrowLeft' || e.key === 'ArrowRight') {
                e.preventDefault();
                listPaneWidth.set(Math.min(LIST_PANE_MAX, Math.max(LIST_PANE_MIN, $listPaneWidth + (e.key === 'ArrowRight' ? 10 : -10))));
                saveListPrefs();
              } else if (e.key === 'Home') { e.preventDefault(); onResizeReset(); }
            }} title={$t('tunnel.resize_hint')}></div>
          <div class="tunnel-detail-pane">
            {#if $selectedTunnel}
              <TunnelDetail {TunnelService}
                on:warning={(event) => showToast(event.detail, 10000)} on:edit={handleEdit}
                on:export={handleExport}
                on:connect={handleConnect}
                on:refresh={handleRefresh} />
              {#if tunnelState($connectionStatus, $selectedTunnel?.name) === 'connected'}
                <div class="stats-section">
                  <StatsDashboard />
                </div>
              {/if}
            {:else}
              <div class="empty-detail">
                <div class="empty-icon-wrap">
                  <Icon name="shield" size={48} strokeWidth={1.25} className="empty-shield" />
                </div>
                <p class="empty-title">{$t('tunnel.no_selection')}</p>
                <div class="empty-actions">
                  <button class="btn-primary" on:click={handleNewTunnelOpen}>
                    <Icon name="plus" size={13} strokeWidth={2} />
                    {$t('tunnel.new_tunnel')}
                  </button>
                  <button class="btn-secondary" on:click={handleImportOpen} title={$t('tunnel.import_hint')}>
                    <Icon name="download" size={13} strokeWidth={2} />
                    {$t('tunnel.import')}
                  </button>
                </div>
                <div class="empty-drop-hint">
                  <Icon name="download" size={12} strokeWidth={1.75} />
                  <span>{$t('tunnel.drop_hint')}</span>
                </div>
              </div>
            {/if}
          </div>
        </div>
      {:else if currentView === 'dnsleak'}
        <div class="tool-view">
          <DNSLeakTest />
        </div>
      {:else if currentView === 'routes'}
        <div class="tool-view">
          <RouteVisualization />
        </div>
      {:else if currentView === 'logs'}
        <div class="logs-view">
          <LogViewer />
        </div>
      {:else if currentView === 'history'}
        <div class="logs-view">
          <History {TunnelService} />
        </div>
      {/if}
    </div>
  </div>

  <!-- Modals -->
  {#if showEditor}
    <div class="modal-backdrop" use:backdrop={() => showEditor = false}>
      <div class="modal modal-editor" use:modal={() => showEditor = false} tabindex="-1"
        role="dialog" aria-modal="true"
        aria-label={editorIsNew ? $t('tunnel.new_tunnel') : $t('tunnel.edit')}>
        <svelte:component this={ConfigEditor}
          bind:content={editorContent}
          bind:name={editName}
          errors={editorErrors}
          isNew={editorIsNew}
          lintName={editorIsNew ? '' : editorOriginalName}
          notice={editorFolderManaged ? $t('tunnel.folder_managed') : ''}
          nameEditable={true}
          on:save={doSave}
          on:cancel={() => showEditor = false} />
      </div>
    </div>
  {/if}

  {#if showSettings}
    <Settings {TunnelService} onClose={() => showSettings = false} {updateInfo} onInstall={handleUpdate} />
  {/if}

  {#if showConflictWarning}
    <ConflictWarning
      conflicts={conflictList}
      on:proceed={handleConflictProceed}
      on:disconnect_proceed={handleConflictDisconnectProceed}
      on:cancel={handleConflictCancel} />
  {/if}

  {#if showZipResult}
    <div class="modal-backdrop" use:backdrop={() => showZipResult = false}>
      <div class="modal modal-zip-result" use:modal={() => showZipResult = false} tabindex="-1"
        role="dialog" aria-modal="true" aria-labelledby="zip-result-title">
        <h3 id="zip-result-title">{$t('import.zip_result_title')}</h3>
        <div class="zip-result-list">
          {#each zipResults as r}
            {@const warning = r.error ? '' : warningText(r.warnings, $t)}
            <div class="zip-result-row">
              <span class="zip-result-icon" class:zip-ok={!r.error} class:zip-err={!!r.error}>{r.error ? '✕' : '✓'}</span>
              <span class="zip-result-name" class:zip-err={!!r.error}>{r.name}</span>
              {#if r.error}<span class="zip-result-msg">{r.error}</span>{:else if warning}<span class="zip-result-msg">{warning}</span>{/if}
            </div>
          {/each}
        </div>
        <div class="zip-result-footer">
          <span class="zip-result-summary">
            {#if zipResults.some(r => !!r.error)}
              {$t('import.zip_summary', { ok: zipResults.filter(r => !r.error).length, fail: zipResults.filter(r => !!r.error).length })}
            {:else}
              {$t('import.zip_summary_ok', { ok: zipResults.length })}
            {/if}
          </span>
          <button class="btn-primary" on:click={() => showZipResult = false}>{$t('import.zip_ok')}</button>
        </div>
      </div>
    </div>
  {/if}
</div>

<style>
  :global(body) {
    margin: 0;
    background: var(--bg-primary);
    color: var(--text-primary);
    font-family: var(--font-sans);
    font-size: 13px;
    line-height: 1.38;
    overflow: hidden;
  }
  .app {
    width: 100vw;
    height: 100vh;
    position: relative;
  }

  /* ---------- Drop overlay ----------
   * IMPORTANT: this sits at z-index 1000 and covers the full viewport.
   * `pointer-events: none` is NOT enough on WebKit — a compositing layer
   * created by `backdrop-filter` on a full-viewport element intercepts
   * custom <button> clicks (form controls like <select>/<input> use a
   * separate native event path and still work, which is why the bug
   * looked inconsistent: modal selects worked, modal close buttons
   * didn't). We use `visibility: hidden` by default so the element is
   * completely removed from hit-testing until a drag is actually in
   * progress. `visibility` still transitions with opacity because we
   * only toggle it on the active class.
   */
  .drop-overlay {
    position: fixed;
    inset: 0;
    background: var(--drop-overlay-bg);
    display: flex;
    align-items: center;
    justify-content: center;
    pointer-events: none;
    z-index: 1000;
    opacity: 0;
    visibility: hidden;
  }
  @media (prefers-reduced-motion: no-preference) {
    .drop-overlay { transition: opacity var(--dur-base) var(--ease-out); }
  }
  /* Descendant (not child >) combinator: Svelte 5 prunes child-combinator
   * rules whose parent class it can't statically prove, and Wails adds
   * .file-drop-target-active at runtime — a `>` here ships commented-out. */
  :global(.file-drop-target-active) .drop-overlay {
    opacity: 1;
    visibility: visible;
    backdrop-filter: blur(10px) saturate(180%);
    -webkit-backdrop-filter: blur(10px) saturate(180%);
  }
  .drop-overlay-content {
    padding: var(--space-10) var(--space-12);
    background: var(--bg-primary);
    border: 2px dashed var(--accent);
    border-radius: var(--radius-lg);
    text-align: center;
    box-shadow: var(--shadow-lg);
  }
  .drop-icon {
    color: var(--accent);
    margin-bottom: var(--space-2);
    display: flex;
    align-items: center;
    justify-content: center;
  }
  .drop-text {
    font: var(--text-title-3);
    color: var(--text-primary);
  }

  /* ---------- Layout ---------- */
  .layout {
    display: flex;
    height: 100%;
  }

  /* ========== SIDEBAR — Material Design Navigation Drawer + Apple Settings hybrid ========== */
  /* Subtle tonal shift from list pane: blends 7% of text color into the base.
   * In dark mode this lifts the sidebar slightly (macOS translucent sidebar
   * feel); in light mode it darkens slightly (Mac Finder sidebar feel). No
   * hard divider line needed — the bg difference IS the hierarchy cue. */
  .sidebar {
    width: 200px;
    background: color-mix(in srgb, var(--bg-secondary) 93%, var(--text-primary));
    display: flex;
    flex-direction: column;
    padding-top: 52px;
    flex-shrink: 0;
  }

  /* ===== Brand area: gradient icon tile + name + tagline ===== */
  .brand-area {
    display: flex;
    align-items: center;
    gap: 12px;
    padding: 8px 16px 18px 16px;
  }
  /* Actual WireGuide logo bitmap. drop-shadow follows the squircle alpha
   * shape (unlike box-shadow which would draw a rectangle). */
  .brand-mark {
    width: 38px;
    height: 38px;
    flex-shrink: 0;
    object-fit: contain;
    filter: drop-shadow(0 6px 14px color-mix(in srgb, var(--accent) 35%, transparent));
    image-rendering: -webkit-optimize-contrast;
  }
  .brand-text {
    display: flex;
    flex-direction: column;
    min-width: 0;
    gap: 1px;
  }
  .brand-name {
    font: 700 14px/18px var(--font-sans);
    color: var(--text-primary);
    letter-spacing: -0.01em;
  }
  .brand-tagline {
    font: 500 10px/13px var(--font-sans);
    color: var(--text-muted);
    letter-spacing: 0.02em;
    text-transform: uppercase;
  }

  /* ===== Nav groups =====
   * No hard dividers — the all-caps section label + spacing carry the
   * hierarchy (macOS Settings.app sidebar pattern). A 0.5px line stretching
   * from edge to edge of a 200px sidebar reads as heavier than intended
   * and competes with the tonal-shift on the sidebar itself. */
  .nav-group {
    padding: 0 8px;
  }
  .nav-group + .nav-group {
    margin-top: 14px;
  }
  .nav-group-label {
    display: block;
    padding: 6px 10px 4px;
    font: 600 10px/13px var(--font-sans);
    color: var(--text-muted);
    text-transform: uppercase;
    letter-spacing: 0.1em;
    user-select: none;
  }

  /* ===== Nav items — bigger, with icon container boxes ===== */
  .nav-item {
    display: flex;
    align-items: center;
    gap: 10px;
    width: 100%;
    height: 42px;
    padding: 0 8px;
    margin-bottom: 1px;
    background: transparent;
    border: 0;
    border-radius: 10px;
    color: var(--text-secondary);
    font: 500 13px/18px var(--font-sans);
    cursor: pointer;
    text-align: left;
    position: relative;
  }
  @media (prefers-reduced-motion: no-preference) {
    .nav-item, .nav-icon-box {
      transition: background-color 140ms ease, color 140ms ease, box-shadow 200ms ease, transform 140ms ease;
    }
  }
  .nav-item:hover {
    background: var(--bg-hover);
    color: var(--text-primary);
  }
  .nav-item:hover .nav-icon-box {
    background: color-mix(in srgb, var(--text-muted) 18%, transparent);
    color: var(--text-primary);
  }
  .nav-item:active:not(.active) {
    background: var(--bg-active);
  }

  /* Icon container: 28×28 rounded tile — Apple Music / Settings style */
  .nav-icon-box {
    display: flex;
    align-items: center;
    justify-content: center;
    width: 28px;
    height: 28px;
    border-radius: 8px;
    background: color-mix(in srgb, var(--text-muted) 12%, transparent);
    color: var(--text-secondary);
    flex-shrink: 0;
  }

  .nav-label {
    flex: 1;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
    letter-spacing: -0.005em;
  }

  /* Connection count badge on Tunnels row */
  .nav-badge {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    min-width: 20px;
    height: 18px;
    padding: 0 6px;
    border-radius: 9px;
    background: var(--green);
    color: #fff;
    font: 700 10px/1 var(--font-sans);
    box-shadow: 0 0 8px color-mix(in srgb, var(--green) 50%, transparent);
    flex-shrink: 0;
  }

  /* Active state: tonal pill (MD3 secondary container) + filled icon tile */
  .nav-item.active {
    background: color-mix(in srgb, var(--accent) 14%, var(--bg-secondary));
    color: var(--accent);
    font-weight: 700;
  }
  .nav-item.active .nav-icon-box {
    background: var(--accent);
    color: #fff;
    box-shadow: 0 2px 6px color-mix(in srgb, var(--accent) 32%, transparent);
  }

  .nav-spacer { flex: 1; }

  /* Footer — natural padding, no hard divider (whitespace separates) */
  .nav-footer {
    padding: 4px 8px 10px;
  }

  /* ---------- Main content ---------- */
  .main-content {
    flex: 1;
    display: flex;
    flex-direction: column;
    overflow: hidden;
  }
  .tunnels-view {
    display: flex;
    flex: 1;
    overflow: hidden;
  }
  .tunnel-list-pane {
    width: 240px;
    flex-shrink: 0;
    overflow-y: auto;
    background: var(--bg-secondary);
  }
  /* Thin draggable divider between the list and detail panes. The hit
     area is a few px wide; a hairline shows the border, and it tints on
     hover/drag so the resize affordance is discoverable. */
  .pane-resizer {
    flex-shrink: 0;
    width: 5px;
    margin: 0 -2px;
    cursor: col-resize;
    background: var(--border);
    background-clip: content-box;
    padding: 0 2px;
    z-index: 3;
  }
  @media (prefers-reduced-motion: no-preference) {
    .pane-resizer { transition: background-color 120ms ease; }
  }
  .pane-resizer:hover, .pane-resizer.resizing {
    background: var(--accent);
  }
  .tunnel-detail-pane {
    flex: 1;
    display: flex;
    flex-direction: column;
    overflow-y: auto;
    background: var(--bg-primary);
  }
  .stats-section {
    padding: 0 var(--space-6) var(--space-4);
  }

  /* ---------- Empty state ---------- */
  .empty-detail {
    display: flex;
    flex-direction: column;
    align-items: center;
    justify-content: center;
    flex: 1;
    color: var(--text-secondary);
    gap: var(--space-3);
    font: var(--text-body);
    padding: var(--space-8);
  }
  .empty-icon-wrap {
    color: var(--text-muted);
    opacity: 0.5;
    margin-bottom: var(--space-1);
  }
  :global(.empty-shield) {
    display: block;
  }
  .empty-title {
    font: var(--text-callout);
    color: var(--text-secondary);
  }
  .empty-actions {
    display: flex;
    gap: var(--space-2);
    margin-top: var(--space-1);
  }
  /* Drop affordance: small dashed pill below the primary actions so users
   * see at idle that this region accepts dragged files. The full-viewport
   * .drop-overlay (above) only appears during an active drag — this hint
   * communicates the capability beforehand. */
  .empty-drop-hint {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    margin-top: var(--space-3);
    padding: 6px 12px;
    border: 1px dashed color-mix(in srgb, var(--text-muted) 55%, transparent);
    border-radius: 999px;
    color: var(--text-muted);
    font: var(--text-footnote);
    line-height: 1;
  }
  @media (prefers-reduced-motion: no-preference) {
    .empty-drop-hint {
      transition: border-color var(--dur-base, 200ms) var(--ease-out, ease),
                  color var(--dur-base, 200ms) var(--ease-out, ease);
    }
  }
  :global(.file-drop-target-active) .empty-drop-hint {
    border-color: var(--accent);
    color: var(--accent);
  }
  .btn-primary {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    height: 28px;
    padding: 0 var(--space-3);
    background: var(--accent);
    border: 0;
    border-radius: var(--radius-sm);
    color: var(--text-inverse);
    cursor: pointer;
    font: var(--text-headline);
  }
  .btn-primary:hover { filter: brightness(1.08); }
  .btn-primary:active { filter: brightness(0.94); }
  .btn-secondary {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    height: 28px;
    padding: 0 var(--space-3);
    background: var(--bg-card);
    border: 0.5px solid var(--border);
    border-radius: var(--radius-sm);
    color: var(--text-primary);
    cursor: pointer;
    font: var(--text-headline);
  }
  .btn-secondary:hover { background: var(--bg-hover); }
  .btn-secondary:active { background: var(--bg-active); }
  @media (prefers-reduced-motion: no-preference) {
    .btn-primary, .btn-secondary {
      transition: background-color var(--dur-fast) var(--ease-out),
                  filter var(--dur-fast) var(--ease-out);
    }
  }

  /* ---------- Tool view (individual tool panel) ---------- */
  .tool-view {
    flex: 1;
    display: flex;
    flex-direction: column;
    padding-top: 52px;
    overflow: hidden;
  }

  .logs-view {
    flex: 1;
    min-height: 0;
    padding-top: 52px;
    display: flex;
    flex-direction: column;
    overflow: hidden;
  }

  /* ---------- Critical helper-failure banner (top-centre, persistent) ---------- */
  .critical-banner {
    position: fixed;
    top: var(--space-3);
    left: 50%;
    transform: translateX(-50%);
    padding: var(--space-3) var(--space-4);
    background: rgba(220, 60, 60, 0.96);
    color: white;
    border-radius: var(--radius-md);
    box-shadow: var(--shadow-md);
    z-index: 400;
    max-width: 640px;
    min-width: 320px;
    font: var(--text-body);
  }
  .critical-banner-title {
    font-weight: 600;
    margin-bottom: var(--space-2);
  }
  .critical-banner-row {
    display: flex;
    align-items: baseline;
    gap: var(--space-2);
    padding: var(--space-1) 0;
    font-size: 0.875rem;
  }
  .critical-banner-where {
    font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
    font-weight: 600;
    flex: 0 0 auto;
  }
  .critical-banner-detail {
    flex: 1 1 auto;
    word-break: break-word;
    opacity: 0.9;
  }
  .critical-banner-time {
    flex: 0 0 auto;
    font-size: 0.75rem;
    opacity: 0.75;
  }
  .critical-banner-close {
    flex: 0 0 auto;
    background: none;
    border: none;
    color: white;
    font-size: 1.125rem;
    cursor: pointer;
    padding: 0 var(--space-2);
    line-height: 1;
  }
  .critical-banner-hint {
    margin-top: var(--space-2);
    font-size: 0.75rem;
    opacity: 0.85;
  }

  /* ---------- Toast (bottom-centre) ---------- */
  .toast {
    position: fixed;
    bottom: var(--space-6);
    left: 50%;
    transform: translateX(-50%);
    padding: var(--space-3) var(--space-4);
    background: var(--bg-card);
    border: 0.5px solid var(--border);
    border-radius: var(--radius-md);
    color: var(--text-primary);
    font: var(--text-body);
    box-shadow: var(--shadow-md);
    z-index: 300;
    max-width: 480px;
    white-space: pre-line;
    word-break: break-word;
  }

  /* ---------- Modal (shared) ---------- */
  .modal-backdrop {
    position: fixed;
    inset: 0;
    background: var(--overlay-bg);
    /* NOTE: no backdrop-filter here. WebKit has a known compositing bug
     * where a child element's box-shadow "bleeds" through the parent's
     * backdrop-filter pass, producing a grey halo around the modal's
     * rounded corners (especially visible at modal open/close transitions).
     * The opaque overlay is enough to separate the modal from the app
     * behind it — blur costs clarity for no visual gain here. */
    display: flex;
    align-items: center;
    justify-content: center;
    z-index: 200;
  }
  .modal {
    background: var(--bg-primary);
    border: 0.5px solid var(--border);
    border-radius: 14px;
    padding: 22px 24px 18px;
    width: 560px;
    max-height: 80vh;
    overflow-y: auto;
    box-shadow: var(--shadow-lg);
  }
  .modal-editor {
    width: 760px;
    height: 500px;
    padding: 0;
    overflow: hidden;
    resize: both;
    min-width: 520px;
    min-height: 360px;
    max-width: calc(100vw - 40px);
    max-height: calc(100vh - 40px);
    border-radius: 14px;
  }
  .modal-zip-result {
    max-width: 90vw;
    max-height: 70vh;
    overflow: hidden;
    display: flex;
    flex-direction: column;
    gap: var(--space-4);
  }
  /* Use .modal.modal-zip-result h3 (specificity 0,3,1) to beat
     .modal h3 (0,2,1 after Svelte scoping) which appears later. */
  .modal.modal-zip-result h3 {
    margin: 0;
    flex-shrink: 0;
  }
  .zip-result-list {
    /* flex: 1 + min-height: 0 is the correct pattern for a scrollable
       child inside a max-height flex container. Without min-height: 0
       the child refuses to shrink below its content size, causing the
       outer container to overflow and clip content instead of scroll. */
    flex: 1;
    min-height: 0;
    overflow-y: auto;
    display: flex;
    flex-direction: column;
    gap: 6px;
  }
  .zip-result-footer {
    flex-shrink: 0;
    display: flex;
    justify-content: space-between;
    align-items: center;
    gap: var(--space-3);
  }
  .zip-result-row {
    display: flex;
    align-items: baseline;
    gap: 8px;
    font-size: 13px;
    color: var(--text-primary);
  }
  .zip-result-icon {
    flex-shrink: 0;
    font-size: 11px;
  }
  .zip-ok { color: var(--green); }
  .zip-err { color: var(--red); }
  .zip-result-name {
    font-weight: 500;
    word-break: break-all;
  }
  .zip-result-msg {
    color: var(--text-secondary);
    font-size: 12px;
    word-break: break-word;
  }
  .zip-result-summary {
    font-size: 12px;
    color: var(--text-secondary);
  }

  .modal h3 {
    margin: 0 0 var(--space-4);
    color: var(--text-primary);
    font: var(--text-title-2);
  }
</style>
