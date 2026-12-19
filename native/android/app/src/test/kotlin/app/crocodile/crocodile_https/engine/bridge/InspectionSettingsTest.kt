package app.crocodile.crocodile_https.engine.bridge

import app.crocodile.crocodile_https.engine.inspect.InspectionEnd
import app.crocodile.crocodile_https.engine.inspect.InspectionStore
import app.crocodile.crocodile_https.engine.inspect.SkippedHost
import app.crocodile.crocodile_https.engine.settings.AppFilterMode
import app.crocodile.crocodile_https.engine.settings.AppSettings
import app.crocodile.crocodile_https.engine.settings.SettingsCodec
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

class InspectionSettingsTest {
    private val ready = AppSettings(
        connectionBypass = true, appFilterMode = AppFilterMode.ONLY, appFilterPackages = listOf("com.android.chrome"),
    )

    private fun rejected(block: () -> Unit): String {
        try {
            block()
        } catch (e: IllegalArgumentException) {
            return e.message ?: ""
        }
        fail("expected IllegalArgumentException")
        return ""
    }

    @Test
    fun itIsOffByDefaultAndSurvivesStorage() {
        assertFalse(AppSettings().httpsInspection)
        assertFalse(AppSettings().inspectionActive)
        val on = ready.copy(httpsInspection = true)
        assertEquals(on, SettingsCodec.decode(SettingsCodec.encode(on)))
        assertTrue(on.inspectionActive)
    }

    @Test
    fun itCannotBeSwitchedOnWithoutTheBypass() {
        val message = rejected { BridgeCodec.applyPatch(ready.copy(connectionBypass = false), mapOf("httpsInspection" to true)) }
        assertTrue(message, message.contains("접속 우회"))
    }

    @Test
    fun itCannotBeSwitchedOnForAllAppsOrForNoApp() {
        val all = rejected { BridgeCodec.applyPatch(ready.copy(appFilterMode = AppFilterMode.ALL), mapOf("httpsInspection" to true)) }
        assertTrue(all, all.contains("선택한 앱만"))
        val exclude = rejected { BridgeCodec.applyPatch(ready.copy(appFilterMode = AppFilterMode.EXCLUDE), mapOf("httpsInspection" to true)) }
        assertTrue(exclude, exclude.contains("선택한 앱만"))
        val none = rejected { BridgeCodec.applyPatch(ready.copy(appFilterPackages = emptyList()), mapOf("httpsInspection" to true)) }
        assertTrue(none, none.contains("앱을 하나 이상"))
    }

    @Test
    fun itSwitchesOnWhenEverythingItNeedsIsThere() {
        assertTrue(BridgeCodec.applyPatch(ready, mapOf("httpsInspection" to true)).httpsInspection)
    }

    @Test
    fun itSwitchesItselfOffWhenWhatItNeedsIsTakenAway() {
        val on = ready.copy(httpsInspection = true)
        assertFalse(BridgeCodec.applyPatch(on, mapOf("connectionBypass" to false)).httpsInspection)
        assertFalse(BridgeCodec.applyPatch(on, mapOf("appFilterMode" to "all")).httpsInspection)
        assertFalse(BridgeCodec.applyPatch(on, mapOf("appFilterPackages" to emptyList<String>())).httpsInspection)
        // Unrelated changes leave it as it is.
        assertTrue(BridgeCodec.applyPatch(on, mapOf("blockAds" to false)).httpsInspection)
    }

    @Test
    fun turningItOffIsAlwaysAllowed_andTheValueMustBeABoolean() {
        assertFalse(BridgeCodec.applyPatch(AppSettings(), mapOf("httpsInspection" to false)).httpsInspection)
        assertFalse(rejected { BridgeCodec.applyPatch(ready, mapOf("httpsInspection" to "yes")) }.isEmpty())
    }

    @Test
    fun theInspectionAlwaysNeedsATunnelRebuild() {
        assertTrue(ready.needsTunnelRebuild(ready.copy(httpsInspection = true)))
    }

    @Test
    fun theSettingsMapTellsWhyItIsNotPossible() {
        assertNull(BridgeCodec.settingsMap(ready)["inspectionProblem"])
        assertNotNull(BridgeCodec.settingsMap(AppSettings())["inspectionProblem"])
        assertEquals(false, BridgeCodec.settingsMap(AppSettings())["httpsInspection"])
    }

    @Test
    fun capturedEntriesAndSkippedNamesAreMappedForTheScreen() {
        val store = InspectionStore()
        val e = store.begin("example.com")
        store.update(e) {
            it.method = "GET"
            it.path = "/a"
            it.status = 200
            it.requestHeaders = listOf("Host" to "example.com")
            it.completed = true
        }
        val m = BridgeCodec.capturedMap(store.snapshot().single())
        assertEquals("example.com", m["host"])
        assertEquals(200, m["status"])
        assertEquals(listOf(listOf("Host", "example.com")), m["requestHeaders"])
        assertEquals("appRejected", BridgeCodec.skippedMap(SkippedHost("a.b", InspectionEnd.APP_REJECTED_CERTIFICATE, 2))["reason"])
        assertEquals(2, BridgeCodec.skippedMap(SkippedHost("a.b", InspectionEnd.SERVER_CERTIFICATE_REJECTED, 2))["count"])
    }
}
