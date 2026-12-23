'use strict';

var should = require('chai').should();
var encryption = require('../lib');
var KeyPair = encryption.keypair;

var ED_PRIV = 'privBrfj4tPx4Przf4XFRAct7NGX28VGvHXPFjfvNphJK3YXvyK19heS';
var ED_PUB_ENC = 'b00103a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8537f5475';
var ED_ADDR = 'AVTR3faWFpAUZN38S87ghtemyaoLNzfRRSJvfX';

function bytes(n, fn) { var a = []; for (var i = 0; i < n; i++) a.push(fn(i)); return a; }

var SM2_RAW = [0x04].concat(bytes(64, function() { return 0x11; }));
var DIL_RAW = bytes(1952, function(i) { return i & 0xff; });
var HYB_RAW = bytes(1984, function(i) { return (i * 7) & 0xff; });

var KATS = {
  sm2:        { type: 2, raw: SM2_RAW, addr: 'AVTR3pgdmAnu8xuE6FiqHBAfQG8H1Wf3wzhSHX' },
  dilithium3: { type: 5, raw: DIL_RAW, addr: 'AVTR4Y1fMXvDe1ZNFqR6m374hxcRnCNTVsxsh5' },
  hybrid:     { type: 6, raw: HYB_RAW, addr: 'AVTR5VDnd3rYMs7cufiUTD5jJbPaZ5omC2Kf4S' },
};

var RESERVED = [
  'AVTR3mRs9t2HDHUs7MLARpcTjyqfWDGc8Usefw',
  'AVTR3asrmxeq4zssf19qBBWCXvfsXMpP9uPqpv',
  'AVTR3iTonTLsWnxC3tskPpQgJSKqweu3QNemkT',
  'AVTR3UkTKGcowapMdwkCwUugFYumFxK28JWTNF',
  'AVTR3j45NqtDSTkwXbKBaeVcFyZsB7yNuhENVa',
  'AVTR3QGwvMz1JgY9UafdxTwzyNutLA6YkEDQUE',
  'AVTR3dfn42wb9Z3hdm4XvJfn5TKojSZAwKTC1M',
  'AVTR3Vx2nfth3S4eK6XhLBJeh72sAPMtYhAL3x',
];

var NEGATIVE = [
  'AVTR3faWFpAUZN38S87ghtemyaoLNzfRRSJvfY', // checksum flipped
  'AVTR4sbKD94LguRktRXwn9ejRxchGWSFZMFJFM', // unknown type 0x63, valid checksum
  'AVTQPSUCiVr77E1tjwsTP31Vufwbb5BothQE5s', // legacy type byte 0x01, valid checksum
  'ZTX3YY1fLqyykqFe7ZCHWHz2Q12vpAA4KD2iQ',  // non-AVTR prefix (must be rejected)
  '', 'AVTR3invalid', 'ZTX3invalid',
];

describe('AVTR address: ed25519 known answer', function() {
  it('static getAddress matches KAT and public key is unchanged', function() {
    var pub = KeyPair.getEncPublicKey(ED_PRIV);
    pub.should.equal(ED_PUB_ENC);
    KeyPair.getAddress(pub).should.equal(ED_ADDR);
  });
});

describe('AVTR address: synthetic raw-key KATs (SM2 must use SM3 checksum)', function() {
  Object.keys(KATS).forEach(function(name) {
    var k = KATS[name];
    it(name + ' KAT via _addressFromRaw', function() {
      KeyPair._addressFromRaw(k.type, k.raw).should.equal(k.addr);
    });
    it(name + ' KAT passes checkAddress', function() {
      KeyPair.checkAddress(k.addr).should.equal(true);
    });
  });
});

describe('AVTR address: generated keys', function() {
  [['ed25519', /^AVTR3/], ['sm2', /^AVTR[34]/], ['dilithium3', /^AVTR4/], ['hybrid', /^AVTR5/]]
    .forEach(function(c) {
      it(c[0] + ' address prefix, length 38, valid, instance == static', function() {
        var kp = new KeyPair(c[0]);
        var a = kp.getAddress();
        a.should.match(c[1]);
        a.length.should.equal(38);
        KeyPair.checkAddress(a).should.equal(true);
        KeyPair.getAddress(kp.getEncPublicKey()).should.equal(a);
      });
    });
  it('SM2 generated addresses always validate (repeat)', function() {
    for (var i = 0; i < 20; i++) KeyPair.checkAddress(new KeyPair('sm2').getAddress()).should.equal(true);
  });
});

describe('AVTR address: checkAddress', function() {
  it('accepts ed25519 KAT', function() { KeyPair.checkAddress(ED_ADDR).should.equal(true); });
  RESERVED.forEach(function(a) {
    it('accepts reserved ' + a, function() { KeyPair.checkAddress(a).should.equal(true); });
  });
  NEGATIVE.forEach(function(a) {
    it('rejects ' + JSON.stringify(a), function() { KeyPair.checkAddress(a).should.equal(false); });
  });
  it('exports ADDRESS constants', function() {
    encryption.ADDRESS_HEADER.should.deep.equal([0x0F, 0xE8, 0xC7]);
    encryption.ADDRESS_LENGTH.should.equal(28);
    encryption.ADDR_TO_SIGN.should.deep.equal({ 0x60: 1, 0x61: 2, 0x62: 5, 0x65: 6 });
    encryption.ADDRESS_TYPE.should.deep.equal({ ed25519: 0x60, sm2: 0x61, dilithium3: 0x62, hybrid: 0x65 });
    encryption.VALID_ADDR_TYPES.should.deep.equal([0x60, 0x61, 0x62, 0x65]);
  });
});
