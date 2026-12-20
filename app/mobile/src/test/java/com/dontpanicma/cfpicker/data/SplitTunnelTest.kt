package com.dontpanicma.cfpicker.data

import org.junit.Assert.assertEquals
import org.junit.Test

class SplitTunnelTest {

    @Test
    fun summaryFollowsModeAndListSize() {
        assertEquals("весь трафик", SplitTunnel.describe(SplitMode.OFF, 0))
        assertEquals("весь трафик", SplitTunnel.describe(SplitMode.OFF, 3))
        assertEquals("кроме выбранных · список пуст", SplitTunnel.describe(SplitMode.EXCLUDE, 0))
        assertEquals("кроме 2 прил.", SplitTunnel.describe(SplitMode.EXCLUDE, 2))
        assertEquals("только выбранные · список пуст", SplitTunnel.describe(SplitMode.ONLY, 0))
        assertEquals("только 4 прил.", SplitTunnel.describe(SplitMode.ONLY, 4))
    }
}
