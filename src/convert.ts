/**
 * Convert circom/snarkjs verification key and proof format to arkworks canonical compressed format
 * 
 * BN254 curve parameters:
 * - Base field modulus: 21888242871839275222246405745257275088696311157297823662689037894645226208583
 * - G1 compressed: 32 bytes (Fp) + flags in MSB
 * - G2 compressed: 64 bytes (Fp2, two Fp) + flags in MSB
 */

export type Protocols = "groth16";
export type Curves = "bn128";

export interface VKey {
  protocol: Protocols;
  curve: Curves;
  nPublic: number;
  vk_alpha_1: string[];
  vk_beta_2: string[][];
  vk_gamma_2: string[][];
  vk_delta_2: string[][];
  vk_alphabeta_12: string[][];
  IC: string[][];
}

export interface Groth16Proof {
  protocol: Protocols;
  curve: Curves;
  pi_a: string[];
  pi_b: string[][];
  pi_c: string[];
}

const BN254_MODULUS = BigInt("21888242871839275222246405745257275088696311157297823662689037894645226208583");
const BN254_MODULUS_HALF = BN254_MODULUS / BigInt(2);

/**
 * Convert a decimal string to a 32-byte little-endian buffer
 */
function fpToBytes(fp: string): Uint8Array {
    const value = BigInt(fp);
    const bytes = new Uint8Array(32);
    let temp = value;
    for (let i = 0; i < 32; i++) {
        bytes[i] = Number(temp & BigInt(0xff));
        temp = temp >> BigInt(8);
    }
    return bytes;
}

/**
 * Determine the sign of y coordinate for Fp (G1)
 * Returns true if y is positive (y <= p/2), false if negative
 * This matches arkworks logic: y <= -y means y is positive
 */
function isYPositive(y: string): boolean {
    const yBigInt = BigInt(y);
    // In BN254, y is positive if y <= p/2 (which is equivalent to y <= -y mod p)
    // This matches arkworks: if y <= -y then YIsPositive
    return yBigInt <= BN254_MODULUS_HALF;
}

/**
 * Determine the sign of y coordinate for Fp2 (G2)
 * For Fp2, we use lexicographic comparison: compare y1 first
 * Returns true if y is positive, false if negative
 */
function isG2YPositive(y0: string, y1: string): boolean {
    const y1BigInt = BigInt(y1);
    const y0BigInt = BigInt(y0);
    
    // Lexicographic comparison: compare y1 first
    if (y1BigInt < BN254_MODULUS_HALF) {
        return true; // y1 < p/2, so y is positive
    } else if (y1BigInt > BN254_MODULUS_HALF) {
        return false; // y1 > p/2, so y is negative
    } else {
        // y1 == p/2, compare y0
        return y0BigInt <= BN254_MODULUS_HALF;
    }
}

/**
 * Serialize a G1 point in compressed format
 * Format: x coordinate (32 bytes) with flags encoded in MSB
 * Flags: bit 6 = infinity, bit 7 = y sign (1 = negative, 0 = positive)
 */
export function serializeG1Compressed(g1Point: string[]): Uint8Array {
    const x = g1Point[0] ?? "0";
    const y = g1Point[1] ?? "0";
    const z = g1Point[2] ?? "1";
    // In circom/snarkjs, infinity point has z != "1" or both x and y are "0"
    const isInfinity = z !== "1" || (x === "0" && y === "0");
    
    const xBytes = fpToBytes(x);
    
    if (isInfinity) {
        // Set bit 6 for infinity (0x40 = 01000000)
        xBytes[31] |= 0x40; // bit 6
    } else {
        // Set bit 7 based on y sign (1 = negative, 0 = positive)
        // bit 7 = 0 means positive y (default)
        // bit 7 = 1 means negative y
        if (!isYPositive(y)) {
            xBytes[31] |= 0x80; // bit 7 for negative y (0x80 = 10000000)
        }
    }
    
    return xBytes;
}

/**
 * Serialize a G2 point in compressed format
 * Format: x coordinate as Fp2 (64 bytes: c0, c1) with flags encoded in MSB of c1
 * Flags: bit 6 = infinity, bit 7 = y sign (1 = negative, 0 = positive)
 */
export function serializeG2Compressed(g2Point: string[][]): Uint8Array {
    // G2 point format: [[x0, x1], [y0, y1], [z0, z1]]
    const x = g2Point[0] ?? ["0", "0"];
    const y = g2Point[1] ?? ["0", "0"];
    const z = g2Point[2] ?? ["1", "0"];
    
    const x0 = x[0] ?? "0";
    const x1 = x[1] ?? "0";
    const y0 = y[0] ?? "0";
    const y1 = y[1] ?? "0";
    const z0 = z[0] ?? "1";
    const z1 = z[1] ?? "0";
    
    // In circom/snarkjs, infinity point has z = ["1", "0"] or all coordinates are "0"
    const isInfinity = z0 !== "1" || z1 !== "0" || (x0 === "0" && x1 === "0" && y0 === "0" && y1 === "0");
    
    const x0Bytes = fpToBytes(x0);
    const x1Bytes = fpToBytes(x1);
    
    // Combine into 64 bytes: c0 (x0, first 32 bytes) then c1 (x1, last 32 bytes)
    // Flags are encoded in the MSB of c1 (byte 63)
    const result = new Uint8Array(64);
    result.set(x0Bytes, 0);
    result.set(x1Bytes, 32);
    
    if (isInfinity) {
        // Set bit 6 for infinity in the MSB of c1 (x1)
        result[63] |= 0x40; // bit 6 (0x40 = 01000000)
    } else {
        // Set bit 7 based on y sign (1 = negative, 0 = positive)
        // For G2 (Fp2), we use lexicographic comparison: compare y1 first, then y0
        // bit 7 = 0 means positive y (default)
        // bit 7 = 1 means negative y
        if (!isG2YPositive(y0, y1)) {
            result[63] |= 0x80; // bit 7 for negative y (0x80 = 10000000)
        }
    }
    
    return result;
}

/**
 * Serialize a u64 as little-endian bytes
 */
function serializeU64(value: number): Uint8Array {
    const bytes = new Uint8Array(8);
    let temp = BigInt(value);
    for (let i = 0; i < 8; i++) {
        bytes[i] = Number(temp & BigInt(0xff));
        temp = temp >> BigInt(8);
    }
    return bytes;
}

/**
 * Convert circom/snarkjs vk to arkworks canonical compressed bytes
 * 
 * @param vk - Verification key in circom/snarkjs format
 * @returns Uint8Array containing the canonical compressed bytes
 */
export function convertVkToArkworks(vk: VKey): Uint8Array {
    const parts: Uint8Array[] = [];
    
    // 1. alpha_g1 (G1Affine)
    parts.push(serializeG1Compressed(vk.vk_alpha_1));
    
    // 2. beta_g2 (G2Affine)
    parts.push(serializeG2Compressed(vk.vk_beta_2));
    
    // 3. gamma_g2 (G2Affine)
    parts.push(serializeG2Compressed(vk.vk_gamma_2));
    
    // 4. delta_g2 (G2Affine)
    parts.push(serializeG2Compressed(vk.vk_delta_2));
    
    // 5. gamma_abc_g1 (Vec<G1Affine>)
    // First serialize the length as u64
    const icLength = vk.IC.length;
    parts.push(serializeU64(icLength));
    
    // Then serialize each G1 point
    for (const icPoint of vk.IC) {
        parts.push(serializeG1Compressed(icPoint));
    }
    
    // Combine all parts
    const totalLength = parts.reduce((sum, part) => sum + part.length, 0);
    const result = new Uint8Array(totalLength);
    let offset = 0;
    for (const part of parts) {
        result.set(part, offset);
        offset += part.length;
    }
    
    return result;
}

/**
 * Convert circom/snarkjs proof to arkworks canonical compressed bytes
 * 
 * Proof structure in arkworks:
 * - a: G1Affine (32 bytes compressed)
 * - b: G2Affine (64 bytes compressed)
 * - c: G1Affine (32 bytes compressed)
 * 
 * Total: 128 bytes
 * 
 * @param proof - Proof in circom/snarkjs format
 * @returns Uint8Array containing the canonical compressed bytes
 */
export function convertProofToArkworks(proof: Groth16Proof): Uint8Array {
    const parts: Uint8Array[] = [];
    
    // 1. a (G1Affine) - corresponds to pi_a
    parts.push(serializeG1Compressed(proof.pi_a));
    
    // 2. b (G2Affine) - corresponds to pi_b
    parts.push(serializeG2Compressed(proof.pi_b));
    
    // 3. c (G1Affine) - corresponds to pi_c
    parts.push(serializeG1Compressed(proof.pi_c));
    
    // Combine all parts
    const totalLength = parts.reduce((sum, part) => sum + part.length, 0);
    const result = new Uint8Array(totalLength);
    let offset = 0;
    for (const part of parts) {
        result.set(part, offset);
        offset += part.length;
    }
    
    return result;
}