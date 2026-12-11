// What the Location Services banner shows for one CheckSSIDPermission
// result ({ has_wifi, has_permission, location_auth }).
//
// show: false when there is no Wi-Fi, the name is readable, or the process
// is authorized (a blank name then is a roam/reconnect, which the
// automation status line reports, not a permission problem).
// descKey: the explanation for the reported Location Services state.
// showSettings: false for 'restricted', which a configuration profile sets
// and the user cannot change in System Settings.
export function ssidPermissionBanner(status) {
  const hidden = { show: false, descKey: '', showSettings: false };
  if (!status || !status.has_wifi || status.has_permission) return hidden;
  const auth = status.location_auth || 'unknown';
  if (auth === 'authorized') return hidden;
  const descKey = {
    denied: 'wifi_permission.desc_denied',
    restricted: 'wifi_permission.desc_restricted',
    not_determined: 'wifi_permission.desc_not_determined',
    disabled: 'wifi_permission.desc_disabled',
  }[auth] || 'wifi_permission.desc';
  return { show: true, descKey, showSettings: auth !== 'restricted' };
}
