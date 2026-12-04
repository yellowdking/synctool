package com.yellowdking.synctool.client

import com.yellowdking.synctool.envelope.RelayProfile
import com.yellowdking.synctool.envelope.SyncUri
import java.io.File
import java.net.ServerSocket
import java.nio.file.Files
import java.util.concurrent.TimeUnit
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Assume

internal class RelayTestHarness {
    var relayProcess: Process? = null
    var relayDataDir: File? = null
    var workDir: File? = null
    lateinit var relayUri: String
    lateinit var relayProfile: RelayProfile

    fun findFreePort(): Int {
        ServerSocket(0).use { sock ->
            return sock.localPort
        }
    }

    fun setUpRelay(): Unit = runBlocking {
        val relayBin = System.getenv("SYNCTOOL_RELAY_BIN")?.trim()
        Assume.assumeTrue(
            "SYNCTOOL_RELAY_BIN is unset; skipping live Go synctool-relay E2E test",
            !relayBin.isNullOrEmpty(),
        )
        val binFile = File(relayBin!!)
        assertTrue("SYNCTOOL_RELAY_BIN does not exist at ${binFile.absolutePath}", binFile.isFile)

        val dataDir = Files.createTempDirectory("synctool-kt-relay-e2e-").toFile()
        val tempWork = Files.createTempDirectory("synctool-kt-work-e2e-").toFile()
        relayDataDir = dataDir
        workDir = tempWork

        val port = findFreePort()
        val listenAddr = "127.0.0.1:$port"

        val initProc = ProcessBuilder(
            binFile.absolutePath,
            "init",
            "--public-host", "127.0.0.1",
            "--listen", listenAddr,
            "--profile", "standard",
            "--spool", "disk",
            "--tls", "selfsigned",
            "--data-dir", dataDir.absolutePath,
        ).redirectErrorStream(true).start()

        val initOut = initProc.inputStream.bufferedReader().readText()
        assertTrue("synctool-relay init timed out", initProc.waitFor(15, TimeUnit.SECONDS))
        assertEquals("synctool-relay init failed:\n$initOut", 0, initProc.exitValue())

        val uriMatch = Regex("""synctool://relay\?[^\s]+""").find(initOut)
            ?: throw IllegalStateException("Failed to extract synctool://relay URI from init output:\n$initOut")
        relayUri = uriMatch.value.trim()
        relayProfile = SyncUri.parseRelayUri(relayUri)

        val serveProc = ProcessBuilder(
            binFile.absolutePath,
            "serve",
            "--public-host", "127.0.0.1",
            "--listen", listenAddr,
            "--profile", "standard",
            "--spool", "disk",
            "--tls", "selfsigned",
            "--data-dir", dataDir.absolutePath,
        ).redirectErrorStream(true).start()
        relayProcess = serveProc

        Thread({
            runCatching {
                serveProc.inputStream.bufferedReader().forEachLine { /* drain logs */ }
            }
        }, "relay-stdout-drain").apply { isDaemon = true }.start()

        SyncClient(relayUri = relayUri, deviceLabel = "ReadyProbe").use { probe ->
            val deadline = System.currentTimeMillis() + 10_000L
            var ready = false
            while (System.currentTimeMillis() < deadline) {
                if (!serveProc.isAlive) {
                    fail("synctool-relay serve exited prematurely with code ${serveProc.exitValue()}")
                }
                try {
                    probe.ping()
                    ready = true
                    break
                } catch (_: Throwable) {
                    delay(100L)
                }
            }
            assertTrue("synctool-relay did not respond to ping within 10s", ready)
        }
        Unit
    }

    fun tearDownRelay(): Unit {
        relayProcess?.let { proc ->
            proc.destroy()
            if (!proc.waitFor(3, TimeUnit.SECONDS)) {
                proc.destroyForcibly()
                proc.waitFor(2, TimeUnit.SECONDS)
            }
        }
        relayProcess = null
        relayDataDir?.deleteRecursively()
        workDir?.deleteRecursively()
    }
}
