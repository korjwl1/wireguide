<script>
  import { onDestroy } from 'svelte';
  import { t } from '../i18n/index.js';
  import { errText } from './errors.js';

  export let TunnelService;
  export let tunnelName;
  export let available;

  let enabled = false;
  let requested = false;
  let loaded = false;
  let saving = false;
  let error = '';
  let disposed = false;

  // Preview refreshes can briefly clear the detail for this same profile.
  // Keep a pending write alive until the keyed tunnel selection changes.
  $: if (available && !requested) load();
  onDestroy(() => { disposed = true; });

  async function load() {
    requested = true;
    try {
      const value = await TunnelService.GetTunnelDynamicDNS(tunnelName);
      if (!disposed) {
        enabled = value;
        loaded = true;
      }
    } catch (e) {
      if (!disposed) error = errText(e);
    }
  }

  async function save(next) {
    const previous = enabled;
    enabled = next;
    saving = true;
    error = '';
    try {
      await TunnelService.SetTunnelDynamicDNS(tunnelName, next);
    } catch (e) {
      if (!disposed) {
        enabled = previous;
        error = errText(e);
      }
    } finally {
      if (!disposed) saving = false;
    }
  }
</script>

{#if available}
  <div class="dynamic-dns">
    <label>
      {$t('tunnel.dynamic_dns')}
      <input id="dynamic-dns" type="checkbox" aria-describedby="dynamic-dns-hint"
        checked={enabled} disabled={!loaded || saving}
        on:change={(event) => save(event.currentTarget.checked)} />
    </label>
    <p id="dynamic-dns-hint">{$t('tunnel.dynamic_dns_hint')}</p>
    {#if error}<p class="error" role="alert">{error}</p>{/if}
  </div>
{/if}

<style>
  .dynamic-dns { margin: 16px 0; }
  label { display: flex; align-items: center; justify-content: space-between; gap: 12px; font-size: 13px; font-weight: 600; color: var(--text-primary); }
  input { width: 16px; height: 16px; accent-color: var(--red); }
  input:focus-visible { outline: 2px solid var(--red); outline-offset: 2px; }
  p { font-size: 12px; line-height: 1.5; color: var(--text-secondary); margin: 6px 0 0; }
  .error { color: var(--red); overflow-wrap: anywhere; }
</style>
