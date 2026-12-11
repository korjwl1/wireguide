<script>
 import { modal, backdrop } from './modal.js';
  import { createEventDispatcher, onDestroy, onMount } from 'svelte';
  import { t } from '../i18n/index.js';

  export let conflicts = [];
  const dispatch = createEventDispatcher();

  // Active tunnels (up, connecting or disconnecting) that share this tunnel's
  // interface Address (owner "address"); the dialog can offer to disconnect
  // them first.
  const ADDRESS_OWNER = 'address';
  $: addressConflicts = conflicts.filter((c) => c.owner === ADDRESS_OWNER);
  $: routeConflicts = conflicts.filter((c) => c.owner !== ADDRESS_OWNER);

  // Match the other modals: Escape cancels.
  function onKeyDown(e) {
    if (e.key === 'Escape') {
      e.preventDefault();
      dispatch('cancel');
    }
  }
  onMount(() => window.addEventListener('keydown', onKeyDown));
  onDestroy(() => window.removeEventListener('keydown', onKeyDown));
</script>

<div class="modal-backdrop" use:backdrop={() => dispatch('cancel')}>
  <div class="modal" use:modal={() => dispatch('cancel')} tabindex="-1"
    role="dialog" aria-modal="true" aria-labelledby="conflict-title">
    <h3 id="conflict-title">{routeConflicts.length === 0 ? $t('conflict.address_title') : $t('conflict.title')}</h3>

    <div class="conflict-list">
      {#each conflicts as conflict}
        <div class="conflict-item">
          <div class="conflict-header">
            <span class="iface">{conflict.interface_name}</span>
            <span class="owner">({conflict.owner === ADDRESS_OWNER ? $t('conflict.same_address') : conflict.owner})</span>
          </div>
          <div class="overlap-list">
            {#each conflict.overlapping_ips.slice(0, 3) as overlap}
              <code class="overlap">{overlap}</code>
            {/each}
            {#if conflict.overlapping_ips.length > 3}
              <span class="overlap-more">{$t('conflict.and_more', { n: conflict.overlapping_ips.length - 3 })}</span>
            {/if}
          </div>
        </div>
      {/each}
    </div>

    {#if routeConflicts.length > 0}
      <p class="warning-text">{$t('conflict.message')}</p>
    {/if}
    {#if addressConflicts.length > 0}
      <p class="warning-text">{$t(addressConflicts.length > 1 ? 'conflict.address_message_many' : 'conflict.address_message')}</p>
    {/if}

    <div class="modal-footer">
      {#if addressConflicts.length > 0}
        <button class="btn btn-warn"
          on:click={() => dispatch('disconnect_proceed', { names: addressConflicts.map((c) => c.interface_name) })}>
          {$t('conflict.disconnect_and_connect', { names: addressConflicts.map((c) => c.interface_name).join(', ') })}
        </button>
      {/if}
      <button class="btn btn-warn" on:click={() => dispatch('proceed')}>
        {$t('conflict.proceed')}
      </button>
      <button class="btn btn-cancel" on:click={() => dispatch('cancel')}>
        {$t('conflict.cancel')}
      </button>
    </div>
  </div>
</div>

<style>
  .modal-backdrop {
    position: fixed;
    inset: 0;
    background: var(--overlay-bg);
    display: flex;
    align-items: center;
    justify-content: center;
    z-index: 300;
  }
  .modal {
    background: var(--bg-primary);
    border: 1px solid var(--yellow);
    border-radius: 12px;
    padding: 24px;
    width: 480px;
    box-shadow: var(--shadow-md);
  }
  h3 { color: var(--yellow); margin: 0 0 16px; }
  .conflict-item {
    background: var(--warn-item-bg);
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 12px;
    margin-bottom: 8px;
  }
  .conflict-header { margin-bottom: 4px; }
  .iface { font-weight: 600; color: var(--text-primary); }
  .owner { color: var(--text-secondary); font-size: 13px; margin-left: 4px; }
  .overlap {
    display: block;
    font-size: 12px;
    color: var(--yellow);
    margin-top: 2px;
  }
  .overlap-more {
    font-size: 12px;
    color: var(--text-muted);
    margin-top: 2px;
    display: block;
  }
  .warning-text {
    font-size: 13px;
    color: var(--text-secondary);
    margin: 12px 0;
  }
  .modal-footer { display: flex; flex-wrap: wrap; gap: 8px; justify-content: flex-end; }
  .btn {
    padding: 8px 16px;
    border: none;
    border-radius: 6px;
    cursor: pointer;
    font-size: 13px;
  }
  .btn-warn { background: var(--yellow); color: var(--bg-primary); font-weight: 600; }
  .btn-cancel { background: var(--bg-card); color: var(--text-primary); }
</style>
