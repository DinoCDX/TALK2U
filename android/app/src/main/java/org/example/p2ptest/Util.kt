package org.example.p2ptest

/** Lowercase hex, for showing keys on screen. */
fun ByteArray.hex(): String = joinToString("") { "%02x".format(it) }

/** Parses hex. Throws on odd length or non-hex characters, so bad input is reported, not guessed. */
fun String.unhex(): ByteArray {
    val s = trim()
    require(s.length % 2 == 0) { "hex must have an even number of digits" }
    return ByteArray(s.length / 2) { i -> s.substring(2 * i, 2 * i + 2).toInt(16).toByte() }
}
