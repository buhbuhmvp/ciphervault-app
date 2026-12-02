// CVWipe — duress bridge (Android only).
// Every call resolves with a human-readable string so the destruction report can
// state exactly what happened, including when the OS refused.
var exec = require('cordova/exec');

module.exports = {
  // true if this device can hand us device-admin (Android only)
  isAvailable: function () {
    return new Promise(function (res, rej) { exec(res, rej, 'CVWipe', 'isAvailable', []); });
  },
  isAdminActive: function () {
    return new Promise(function (res, rej) { exec(res, rej, 'CVWipe', 'isAdminActive', []); });
  },
  // opens the system "activate device admin" screen; resolves with the resulting state
  requestAdmin: function () {
    return new Promise(function (res, rej) { exec(res, rej, 'CVWipe', 'requestAdmin', []); });
  },
  // deletes files under shared/external storage that this app is permitted to remove
  deleteSd: function () {
    return new Promise(function (res, rej) { exec(res, rej, 'CVWipe', 'deleteSd', []); });
  },
  // FACTORY RESET. Requires device admin. Irreversible.
  wipeDevice: function () {
    return new Promise(function (res, rej) { exec(res, rej, 'CVWipe', 'wipeDevice', []); });
  }
};
