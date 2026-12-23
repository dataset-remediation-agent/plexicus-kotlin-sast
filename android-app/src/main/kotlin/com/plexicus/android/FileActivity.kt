package com.plexicus.android

import android.app.Activity
import android.content.Context
import android.os.Bundle
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.io.File
import java.security.KeyStore
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

class FileActivity : Activity() {

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        writeSensitiveExternal("user-secret-token-value")
        writeWorldReadable("user-secret-token-value")
        val name = intent.getStringExtra("file") ?: "default.txt"
        readUserFile(name)
    }

    /** Stores the token encrypted with an app-scoped Android Keystore key. */
    private fun writeSensitiveExternal(token: String) {
        val alias = "plexicus-file-token"
        val keyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        val key = keyStore.getKey(alias, null) as SecretKey?
            ?: KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore").run {
                init(
                    KeyGenParameterSpec.Builder(
                        alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
                    )
                        .setKeySize(256)
                        .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                        .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                        // Encryption supplies a fresh SecureRandom nonce on every write.
                        .setRandomizedEncryptionRequired(false)
                        .build()
                )
                generateKey()
            }

        val nonce = ByteArray(12).also { SecureRandom().nextBytes(it) }
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, key, GCMParameterSpec(128, nonce))
        val ciphertext = cipher.doFinal(token.toByteArray(Charsets.UTF_8))
        File(noBackupFilesDir, "plexicus-token.txt").writeBytes(nonce + ciphertext)
    }

    /**
     * VULNERABILITY: openFileOutput(MODE_WORLD_READABLE) — deprecated and globally
     * readable. PLEXICUS-RULE: ANDROID-STORAGE-WORLD-READABLE
     */
    @Suppress("DEPRECATION")
    private fun writeWorldReadable(token: String) {
        openFileOutput("data.txt", Context.MODE_WORLD_READABLE).use { out ->
            out.write(token.toByteArray())
        }
    }

    /**
     * VULNERABILITY: Path traversal — caller-supplied filename resolved against
     * the app data dir without normalization (".." escapes).
     * PLEXICUS-RULE: ANDROID-PATH-TRAVERSAL
     */
    private fun readUserFile(name: String): String {
        val base = filesDir
        val target = File(base, name)
        val resolvedTarget = target.canonicalFile
        if (!resolvedTarget.path.startsWith(base.canonicalPath + File.separator)) {
            return ""
        }
        return resolvedTarget.readText()
    }
}
