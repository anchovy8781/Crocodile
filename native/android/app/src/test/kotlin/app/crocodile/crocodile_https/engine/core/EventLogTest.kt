package app.crocodile.crocodile_https.engine.core

import java.io.File
import java.util.TimeZone
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class EventLogTest {
    private fun dir(): File = java.nio.file.Files.createTempDirectory("crocodile-log").toFile()

    private fun store(d: File = dir(), max: Long = 256 * 1024, t: LongArray = longArrayOf(1_000)): EventLogStore =
        EventLogStore(File(d, "events.log"), max) { t[0]++ }

    @Test
    fun nothingIsRecordedWhileItIsOff() {
        val s = store()
        s.record(LogLevel.INFO, "상태", "보호 활성화")
        assertEquals(0, s.read(10).size)
        assertEquals(0L, s.sizeBytes())
    }

    @Test
    fun recordsAndReadsBackInOrder() {
        val s = store().also { it.enabled = true }
        s.record(LogLevel.INFO, "상태", "연결 중")
        s.record(LogLevel.ERROR, "오류", "터널 입출력 오류")
        val r = s.read(10)
        assertEquals(listOf("연결 중", "터널 입출력 오류"), r.map { it.message })
        assertEquals(listOf(LogLevel.INFO, LogLevel.ERROR), r.map { it.level })
        assertTrue(r[0].atMillis < r[1].atMillis)
        assertEquals(1, s.read(1).size)
        assertEquals("터널 입출력 오류", s.read(1)[0].message)
    }

    @Test
    fun controlCharactersCannotForgeEntries() {
        val s = store().also { it.enabled = true }
        s.record(LogLevel.INFO, "a\tb\nc", "line1\nline2\t99\tE\tfake")
        val r = s.read(10)
        assertEquals(1, r.size)
        assertFalse(r[0].message.contains('\n'))
        assertFalse(r[0].message.contains('\t'))
        assertEquals("a b c", r[0].category)
    }

    @Test
    fun longMessagesAreCut() {
        val s = store().also { it.enabled = true }
        s.record(LogLevel.WARN, "x", "가".repeat(1000))
        assertEquals(300, s.read(1)[0].message.length)
    }

    @Test
    fun theFileStaysBounded() {
        val s = store(max = 2000).also { it.enabled = true }
        repeat(500) { s.record(LogLevel.INFO, "요약", "질의 $it 건 처리, 차단 ${it / 3} 건") }
        assertTrue("size ${s.sizeBytes()}", s.sizeBytes() < 2000 * 3)
        val r = s.read(Int.MAX_VALUE)
        assertTrue(r.isNotEmpty())
        assertTrue("newest entry kept", r.last().message.startsWith("질의 499"))
    }

    @Test
    fun clearRemovesEverything() {
        val s = store(max = 500).also { it.enabled = true }
        repeat(50) { s.record(LogLevel.INFO, "c", "message number $it") }
        s.clear()
        assertEquals(0, s.read(10).size)
        assertEquals(0L, s.sizeBytes())
        s.record(LogLevel.INFO, "c", "after")
        assertEquals(1, s.read(10).size)
    }

    @Test
    fun exportTextHasHeaderCountAndReadableLines() {
        val s = store(t = longArrayOf(0L)).also { it.enabled = true }
        s.record(LogLevel.INFO, "상태", "보호 활성화")
        s.record(LogLevel.WARN, "DNS", "서버 응답 없음")
        val text = s.exportText(listOf("Crocodile HTTPS 네트워크 로그"), TimeZone.getTimeZone("UTC"))
        val lines = text.lines()
        assertEquals("Crocodile HTTPS 네트워크 로그", lines[0])
        assertEquals("항목 수: 2", lines[1])
        assertEquals("1970-01-01 00:00:00 [정보] 상태 | 보호 활성화", lines[3])
        assertEquals("1970-01-01 00:00:00 [경고] DNS | 서버 응답 없음", lines[4])
    }

    @Test
    fun aDamagedFileIsSkippedLineByLine() {
        val d = dir()
        File(d, "events.log").writeText("garbage\n5\tI\tc\tok\n6\tZ\tc\tbad level\nx\tI\tc\tbad time\n", Charsets.UTF_8)
        val s = store(d)
        val r = s.read(10)
        assertEquals(1, r.size)
        assertEquals("ok", r[0].message)
    }
}
