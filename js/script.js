function op_hash160(i1)
{
    //assert_type(i1, "Uint8Array");

    return bitcoinjs.crypto.hash160(i1);
}

function op_hash256(i1)
{
    //assert_type(i1, "Uint8Array");

    return bitcoinjs.crypto.hash256(i1);
}

function op_cat(i1, i2)
{
    //assert_type(i1, "Uint8Array");
    //assert_type(i2, "Uint8Array");

    var o = new Uint8Array(i1.length + i2.length);
    o.set(i1);
    o.set(i2, i1.length);
    return o;
}

// Convert a non-negative integer to a Uint8Array of `len` bytes (little-endian)
function intToLEUint8Array(n, len)
{
    var out = new Uint8Array(len);
    for (var i = 0; i < len; i++) {
        out[i] = n & 0xff;
        n = n >>> 8;
    }
    return out;
}

// Encode integer using Bitcoin Script's minimal numeric encoding.
// Returns a Uint8Array with little-endian magnitude and sign bit in the
// most-significant byte. For zero returns an empty Uint8Array.
function intToScriptNum(n)
{
    if (n === 0) return new Uint8Array(0);
    var negative = n < 0;
    var absvalue = negative ? -n : n;
    var out = [];
    while (absvalue > 0) {
        out.push(absvalue & 0xff);
        absvalue = Math.floor(absvalue / 256);
    }

    // If the most significant byte has the highest bit set, append a
    // padding byte to avoid being interpreted as negative. For negative
    // numbers set the sign bit instead.
    var last = out[out.length - 1];
    if (last & 0x80) {
        out.push(negative ? 0x80 : 0x00);
    } else if (negative) {
        out[out.length - 1] = last | 0x80;
    }

    return new Uint8Array(out);
}

// Sum all bytes in a Uint8Array and return the integer sum
function sumBytes(u8)
{
    var s = 0;
    for (var i = 0; i < u8.length; i++) s += u8[i];
    return s;
}

// Find a nonce (minimally encoded per Bitcoin Script numeric encoding)
// such that sum(op_hash160(op_cat(msg, nonce))) === checksum.
// Parameters:
// - msg: Uint8Array
// - checksum: integer target sum
// - opts: optional object {maxNonce: number (default 2**32-1)}
// Returns: integer nonce (numeric) when found, or null if not found within maxNonce.
function find_nonce(msg, checksum, opts)
{
    opts = opts || {};
    var maxNonce = (typeof opts.maxNonce === 'number') ? opts.maxNonce : 0xFFFFFFFF;

    // quick validation
    if (!(msg instanceof Uint8Array)) throw new Error('msg must be Uint8Array');
    if (typeof checksum !== 'number') throw new Error('checksum must be a number');

    for (var n = 0; n <= maxNonce; n++) {
        var nonce = intToScriptNum(n);
        var cat = op_cat(msg, nonce);
        var h160 = op_hash160(cat);
        var s = sumBytes(h160);
        if (s === checksum) return n;
    }

    return null;
}


/*
function snippet_byte_start(j)
{
    return `// *** ${j} byte of <sighash>
OP_DUP
OP_TOALTSTACK  // <byte-value>
OP_CAT
OP_HASH160

`;
}

function snippet_merkle_verify(j, i)
{
    return `// ${i} of ${j} merkle verify step
OP_SWAP
OP_IF
OP_SWAP
OP_ENDIF
OP_CAT
OP_HASH160`
}

function snippet_update_alt_stack()
{
    return `
OP_FROMALTSTACK
OP_SWAP
OP_FROMALTSTACK
OP_CAT
OP_TOALTSTACK
OP_CAT
OP_HASH160
OP_TOALTSTACK`
}

function lamport_script(pubkey)
{
    var script = `// witness script
`;
    for(j = 0; j < 20; j++)
    {
        script += snippet_byte_start(j+1);

        for(i = 0; i < 8; i++)
        {
            script += snippet_merkle_verify(j+1, i+1);
            script += "\r\n";
            script += "\r\n";
        }

        if(j == 0)
        {
            script += `// *** ${j+1} push state to alt-stack
OP_TOALTSTACK // <pubkey-build>

`;
        }
        else{
            script += `// *** ${j+1} update state on alt-stack
OP_FROMALTSTACK // <byte-value>

// stack: ... <merkle-root> <byte-value> | alt-stack: <sighash-build> <pubkey-build>
${snippet_update_alt_stack()}

`;
        }
    }

    script += `// *** finished building the sighash and pubkey
OP_FROMALTSTACK // <pubkey>

<0x${pubkey.toString('hex')}>
OP_EQUALVERIFY

OP_FROMALTSTACK // <sighash>`;

    return script;
}
*/