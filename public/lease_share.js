/**
 * Lease deep links: `#lease=<id>` highlights a lease row and pre-fills
 * the verify form, and every row click keeps the URL shareable.
 * Browser: <script src="lease_share.js"></script> exposes window.LeaseShare.
 * Node: require('./lease_share.js') returns the same API (unit-tested).
 * Lease ids are opaque tokens ([A-Za-z0-9_.:-]{1,128}); anything else
 * resolves to null and the deck behaves as if no fragment was given.
 */
(function (root, factory) {
  if (typeof module !== 'undefined' && module.exports) {
    module.exports = factory();
  } else {
    root.LeaseShare = factory();
  }
})(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  'use strict';

  var ID_RE = /^[A-Za-z0-9_.:-]{1,128}$/;

  function cleanId(value) {
    if (typeof value !== 'string') return null;
    var t = value.trim();
    return ID_RE.test(t) ? t : null;
  }

  function domIdFor(leaseId) {
    var clean = cleanId(leaseId);
    if (!clean) return null;
    return 'lease-' + clean.replace(/[^A-Za-z0-9_-]/g, '_');
  }

  function parseLeaseHash(hash) {
    if (typeof hash !== 'string') return null;
    var h = hash.trim();
    if (h.charAt(0) === '#') h = h.slice(1);
    var m = /^(?:lease=)?(.+)$/.exec(h);
    if (!m) return null;
    return cleanId(decodeURIComponent(m[1].replace(/\+/g, ' ')));
  }

  function buildLeaseHash(leaseId) {
    var clean = cleanId(leaseId);
    if (!clean) return '';
    return '#lease=' + encodeURIComponent(clean);
  }

  return {
    parseLeaseHash: parseLeaseHash,
    buildLeaseHash: buildLeaseHash,
    domIdFor: domIdFor
  };
});
