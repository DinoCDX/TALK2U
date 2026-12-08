package org.example.p2ptest

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

class UtilTest {
    @Test
    fun hexRoundTrips() {
        val bytes = byteArrayOf(0, 1, 0x7f, -1)
        assertEquals("00017fff", bytes.hex())
        assertArrayEquals(bytes, "00017fff".unhex())
    }

    @Test
    fun badHexIsRejected() {
        assertThrows(IllegalArgumentException::class.java) { "abc".unhex() }
        assertThrows(NumberFormatException::class.java) { "zz".unhex() }
    }
}
