'use strict';

// Sign type byte embedded in encoded private/public keys
const SIGN_TYPE = {
  ed25519:    0x01,
  sm2:        0x02,
  // 0x04 (CFCA) is a dead slot — never used
  dilithium3: 0x05,
  hybrid:     0x06,
};

// Address byte embedded in encoded addresses (AvatarLabs AVTR format).
// Independent of the sign type byte; the checksum hash algorithm must always
// be chosen from the SIGN type, never from this byte.
const ADDRESS_TYPE = {
  ed25519:    0x60,  // -> AVTR3
  sm2:        0x61,  // -> AVTR3 (~58%) / AVTR4 (~42%)
  dilithium3: 0x62,  // -> AVTR4
  hybrid:     0x65,  // -> AVTR5
};

// Address layout: base58(0F E8 C7 | typeByte | hash20 | checksum4) = 28 bytes = 38 chars
const ADDRESS_HEADER = [0x0F, 0xE8, 0xC7];
const ADDRESS_LENGTH = 28;

// Maps sign type byte -> address byte
const SIGN_TO_ADDR = {
  0x01: 0x60,
  0x02: 0x61,
  0x05: 0x62,
  0x06: 0x65,
};

// Maps address byte -> sign type byte
const ADDR_TO_SIGN = {
  0x60: 0x01,
  0x61: 0x02,
  0x62: 0x05,
  0x65: 0x06,
};

// Valid sign type bytes for private/public key validation
const VALID_SIGN_TYPES = [0x01, 0x02, 0x05, 0x06];

// Valid address bytes for address validation
const VALID_ADDR_TYPES = [0x60, 0x61, 0x62, 0x65];

module.exports = {
  SIGN_TYPE,
  ADDRESS_TYPE,
  SIGN_TO_ADDR,
  ADDR_TO_SIGN,
  ADDRESS_HEADER,
  ADDRESS_LENGTH,
  VALID_SIGN_TYPES,
  VALID_ADDR_TYPES,
};
