// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0
package com.github.tacplusdev.kernel.cluster;

import java.util.ArrayDeque;
import java.util.Deque;
import java.util.HashSet;
import java.util.Set;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * kernel#113: a trace id is 22 base64url characters, 128 bits from a CSPRNG,
 * and kernel draws again on a value the entropy check refuses.
 */
class TraceIdsTest {

    @Test
    void drawnIds_are22Base64urlCharacters_andDistinct() {
        Set<String> seen = new HashSet<>();
        for (int i = 0; i < 1000; i++) {
            String id = TraceIds.draw();
            assertEquals(22, id.length(), id);
            assertTrue(id.matches("[A-Za-z0-9_-]{22}"), id);
            assertNull(TraceIds.refusal(id));
            assertTrue(seen.add(id));
        }
    }

    @Test
    void lowEntropyDraw_isDrawnAgain() {
        Deque<byte[]> draws = new ArrayDeque<>();
        draws.add(new byte[16]); // all zero bits: "AAAAAAAAAAAAAAAAAAAAAA"
        byte[] good = {0x3f, 0x12, (byte) 0xa9, 0x50, 0x07, (byte) 0xe4, 0x61, (byte) 0xbb,
                0x2c, (byte) 0x98, 0x1d, 0x76, (byte) 0xc3, 0x0a, 0x5f, (byte) 0xd2};
        draws.add(good);

        String id = TraceIds.draw(draws::poll);

        assertTrue(draws.isEmpty(), "the refused draw was replaced by the next one");
        assertNull(TraceIds.refusal(id));
        assertEquals(java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(good), id);
    }

    @Test
    void refusals_nameTheRule_neverTheValue() {
        assertNull(TraceIds.refusal("Px3k9QmZ_r2aT7vLc0Yh-w"));

        assertEquals("invalid character", TraceIds.refusal("Px3k9QmZ+r2aT7vLc0Yh-w"));
        assertEquals("invalid character", TraceIds.refusal("Px3k9QmZ r2aT7vLc0Yh-w"));
        assertEquals("invalid character", TraceIds.refusal("0f8e6a52-9b1c-4d7e-8a3f-2c6b1e9d4a70"));
        assertEquals("wrong length", TraceIds.refusal("Px3k9QmZ_r2aT7vLc0Yh-"));
        assertEquals("wrong length", TraceIds.refusal("Px3k9QmZ_r2aT7vLc0Yh-wQ"));
        assertEquals("wrong length", TraceIds.refusal(""));

        assertEquals("low entropy", TraceIds.refusal("AAAAAAAAAAAAAAAAAAAAAA"), "one character");
        assertEquals("low entropy", TraceIds.refusal("abababababababababababab".substring(0, 22)), "a period of 2");
        assertEquals("low entropy", TraceIds.refusal("abc123XYZabc123XYZabc1"), "a period of 9");
        assertEquals("low entropy", TraceIds.refusal("Px3k9QmZ_rABCDvLc0Yh-w"), "a run up the alphabet");
        assertEquals("low entropy", TraceIds.refusal("Px3k9QmZ_r9876vLc0Yh-w"), "a run down the alphabet");
        assertEquals("low entropy", TraceIds.refusal("Px3k9QmZ_rqqqqvLc0Yh-w"), "a run of one character");
        assertEquals("low entropy", TraceIds.refusal("Px3k9QmZ_rz012vLc0Yh-w"), "a run across z and 0");
    }
}
