<script>
  // Shows a persistent banner when Location Services permission is needed
  // to read the current Wi-Fi SSID. Polls every 2s while the window is
  // visible and auto-dismisses once permission is granted.
  import { onDestroy } from 'svelte';
  import { t } from '../i18n/index.js';
  import { windowVisible } from '../stores/automation.js';
  import { ssidPermissionBanner } from './ssidPermission.js';

  export let TunnelService;

  // null until the first CheckSSIDPermission result arrives; then
  // ssidPermissionBanner's { show, descKey, showSettings }.
  let banner = null;
  let pollTimer = null;
  // One CheckSSIDPermission at a time: its ipconfig probe can take up to
  // 3 s, longer than the poll period.
  let inflight = false;
  let destroyed = false;
  let visible = true;

  async function check() {
    if (!TunnelService) return;
    try {
      banner = ssidPermissionBanner(await TunnelService.CheckSSIDPermission());
    } catch (_) {
      banner = ssidPermissionBanner(null); // fail open — don't block the UI
      return;
    }
    if (banner.show) startPolling();
  }

  function stopPolling() {
    if (pollTimer) { clearInterval(pollTimer); pollTimer = null; }
  }

  async function poll() {
    if (inflight) return;
    inflight = true;
    try {
      const next = ssidPermissionBanner(await TunnelService.CheckSSIDPermission());
      if (destroyed) return;
      banner = next;
      if (!next.show) stopPolling();
    } catch (_) {
    } finally {
      inflight = false;
    }
  }

  function startPolling() {
    if (pollTimer || destroyed || !visible) return;
    pollTimer = setInterval(poll, 2000);
  }

  // Nothing to keep live while the window is hidden; when it is shown
  // again, check at once rather than a full period later.
  const unsubscribeVisible = windowVisible.subscribe((v) => {
    visible = v;
    if (!v) {
      stopPolling();
    } else if (banner && banner.show && !pollTimer && !destroyed) {
      poll();
      startPolling();
    }
  });

  function openSettings() {
    TunnelService.OpenLocationSettings();
  }

  check();

  onDestroy(() => {
    destroyed = true;
    unsubscribeVisible();
    stopPolling();
  });
</script>

{#if banner && banner.show}
  <div class="permission-banner" role="alert">
    <div class="banner-icon">⚠</div>
    <div class="banner-body">
      <p class="banner-title">{$t('wifi_permission.title')}</p>
      <p class="banner-desc">{$t(banner.descKey)}</p>
    </div>
    {#if banner.showSettings}
      <button class="banner-btn" on:click={openSettings}>
        {$t('wifi_permission.open_settings')}
      </button>
    {/if}
  </div>
{/if}

<style>
  .permission-banner {
    display: flex;
    align-items: flex-start;
    gap: var(--space-3);
    padding: var(--space-3) var(--space-3);
    background: color-mix(in srgb, var(--accent-yellow, #FF9500) 10%, transparent);
    border: 0.5px solid var(--accent-yellow, #FF9500);
    border-radius: var(--radius-sm, 6px);
    margin-bottom: var(--space-3);
  }
  .banner-icon {
    font-size: 16px;
    line-height: 1.4;
    color: var(--accent-yellow, #FF9500);
    flex-shrink: 0;
  }
  .banner-body {
    flex: 1;
    min-width: 0;
  }
  .banner-title {
    font: var(--text-body);
    font-weight: 600;
    color: var(--text-primary);
    margin: 0 0 2px;
  }
  .banner-desc {
    font: var(--text-footnote);
    color: var(--text-secondary);
    margin: 0;
  }
  .banner-btn {
    flex-shrink: 0;
    padding: 0 var(--space-3);
    min-height: 28px;
    background: var(--accent, #007AFF);
    border: none;
    border-radius: var(--radius-sm, 6px);
    color: #fff;
    font: var(--text-body);
    cursor: pointer;
    white-space: nowrap;
    align-self: center;
  }
  .banner-btn:hover { filter: brightness(1.08); }
</style>
