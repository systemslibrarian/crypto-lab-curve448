import { sha512 } from '@noble/hashes/sha2.js';
import { shake256 } from '@noble/hashes/sha3.js';

/**
 * Observable comparison of the two EdDSA hash regimes.
 *
 * RFC 8032 §§5.1.5–5.1.6 and §§5.2.5–5.2.6 split each expanded seed
 * into raw scalar input and a secret prefix. Ed25519 uses 64 SHA-512 bytes;
 * Ed448 requests 114 SHAKE256 bytes. The signing algorithm prunes and
 * interprets the first half as a scalar. It uses the prefix and message to
 * derive the nonce. This module returns the raw digest and both halves.
 */

export interface HashSplit {
  algo: string;
  seedLen: number;
  digestLen: number;
  fixedOutput: boolean;
  digest: Uint8Array;
  scalarHalf: Uint8Array;
  prefixHalf: Uint8Array;
}

/** Ed25519 regime: SHA-512 over a 32-byte seed, split 32 / 32. */
export function sha512Split(seed: Uint8Array): HashSplit {
  const digest = sha512(seed); // always 64 bytes — length is not a parameter
  return {
    algo: 'SHA-512',
    seedLen: seed.length,
    digestLen: digest.length,
    fixedOutput: true,
    digest,
    scalarHalf: digest.slice(0, 32),
    prefixHalf: digest.slice(32),
  };
}

/**
 * Ed448 regime: SHAKE256 over a 57-byte seed, squeezed to `outLen` bytes
 * (114 for Ed448) and split in half. `outLen` is a real parameter of the XOF —
 * ask for more, get more, from the same sponge state.
 */
export function shake256Split(seed: Uint8Array, outLen = 114): HashSplit {
  const digest = shake256(seed, { dkLen: outLen });
  const half = outLen / 2;
  return {
    algo: 'SHAKE256',
    seedLen: seed.length,
    digestLen: digest.length,
    fixedOutput: false,
    digest,
    scalarHalf: digest.slice(0, half),
    prefixHalf: digest.slice(half),
  };
}
