package org.chakravyuh.attestation

import com.android.keyattestation.verifier.GoogleTrustAnchors
import com.android.keyattestation.verifier.KeyDescription
import com.android.keyattestation.verifier.LogHook
import com.android.keyattestation.verifier.Origin
import com.android.keyattestation.verifier.SecurityLevel
import com.android.keyattestation.verifier.VerificationResult
import com.android.keyattestation.verifier.VerifiedBootState
import com.android.keyattestation.verifier.Verifier
import com.android.keyattestation.verifier.VerifyRequestLog
import com.google.gson.JsonParser
import com.google.protobuf.ByteString
import java.io.ByteArrayInputStream
import java.net.URI
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.time.Instant
import javax.net.ssl.HttpsURLConnection

private val hardware = setOf(SecurityLevel.TRUSTED_ENVIRONMENT, SecurityLevel.STRONG_BOX)
private const val maxRevocationBytes = 2 * 1024 * 1024

private class Description : LogHook, VerifyRequestLog {
    var value: KeyDescription? = null
        private set

    override fun createRequestLog(): VerifyRequestLog = this

    override fun logKeyDescription(keyDescription: KeyDescription) {
        value = keyDescription
    }
}

private fun revokedSerials(): Set<String> {
    val url = URI.create("https://android.googleapis.com/attestation/status").toURL()
    val connection = url.openConnection() as HttpsURLConnection
    try {
        connection.connectTimeout = 3500
        connection.readTimeout = 3500
        connection.instanceFollowRedirects = false
        connection.useCaches = false
        connection.setRequestProperty("Cache-Control", "no-cache")
        require(connection.responseCode == 200)
        val data = connection.inputStream.use { it.readNBytes(maxRevocationBytes + 1) }
        require(data.size <= maxRevocationBytes)
        val entries = JsonParser.parseString(data.toString(Charsets.UTF_8)).asJsonObject
            .getAsJsonObject("entries")
        return entries.entrySet().mapTo(mutableSetOf()) { entry ->
            val status = entry.value.asJsonObject.get("status").asString
            require(status == "REVOKED" || status == "SUSPENDED")
            require(entry.key.matches(Regex("[0-9a-fA-F]{1,64}")))
            entry.key.toBigInteger(16).toString(16)
        }
    } finally {
        connection.disconnect()
    }
}

private fun verifiedKey(): String {
    val fields = System.`in`.readNBytes(132_001)
    require(fields.size <= 132_000)
    val lines = fields.toString(Charsets.US_ASCII).trimEnd('\n').split('\n')
    require(lines.size in 7..13)
    val challenge = lines[0].hexToByteArray()
    val packageName = lines[1]
    val signer = ByteString.copyFrom(lines[2].hexToByteArray())
    val minimumVersion = lines[3].toBigInteger()
    val now = Instant.parse(lines[4])
    require(challenge.size == 32 && signer.size() == 32 && minimumVersion.signum() > 0)

    val factory = CertificateFactory.getInstance("X.509")
    val chain = lines.drop(5).map { hex ->
        require(hex.length in 2..16384)
        val der = hex.hexToByteArray()
        val cert = factory.generateCertificate(ByteArrayInputStream(der)) as X509Certificate
        require(cert.encoded.contentEquals(der))
        cert
    }
    val revoked = revokedSerials()
    val description = Description()
    val result = Verifier(GoogleTrustAnchors, { revoked }, { now }).verify(chain, log = description)
    require(result is VerificationResult.Success)
    require(result.challenge == ByteString.copyFrom(challenge))
    require(result.deviceLocked && result.verifiedBootState == VerifiedBootState.VERIFIED)
    require(result.publicKey.encoded.contentEquals(chain.first().publicKey.encoded))
    val key = requireNotNull(description.value)
    require(key.attestationSecurityLevel in hardware && key.keyMintSecurityLevel in hardware)
    require(key.hardwareEnforced.origin == Origin.GENERATED)
    require(key.hardwareEnforced.attestationApplicationId == null)
    val app = requireNotNull(key.softwareEnforced.attestationApplicationId)
    require(app.signatures == setOf(signer))
    val expected = app.packages.single()
    require(expected.name == packageName && expected.version >= minimumVersion)
    return result.publicKey.encoded.toHexString()
}

fun main() {
    try {
        println(verifiedKey())
    } catch (_: Exception) {
        System.err.println("Android attestation refused")
        kotlin.system.exitProcess(1)
    }
}
