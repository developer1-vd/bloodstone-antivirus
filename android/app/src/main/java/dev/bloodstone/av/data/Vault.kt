package dev.bloodstone.av.data

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import dev.bloodstone.av.core.Account
import dev.bloodstone.av.core.Algorithm
import dev.bloodstone.av.core.Totp
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/** Seals/opens bytes. Production uses the Android Keystore; tests can supply a software key. */
interface SecretBox {
    fun seal(plain: ByteArray): ByteArray
    fun open(sealed: ByteArray): ByteArray
}

/** AES-256-GCM with a non-exportable key held by the Android Keystore (hardware-backed where available). */
class KeystoreBox(private val alias: String = "bloodstone_authenticator") : SecretBox {
    private fun key(): SecretKey {
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        (ks.getKey(alias, null) as? SecretKey)?.let { return it }
        val gen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        gen.init(
            KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .build()
        )
        return gen.generateKey()
    }

    override fun seal(plain: ByteArray): ByteArray = gcmSeal(key(), plain)
    override fun open(sealed: ByteArray): ByteArray = gcmOpen(key(), sealed)

    companion object {
        fun gcmSeal(key: SecretKey, plain: ByteArray): ByteArray {
            val c = Cipher.getInstance("AES/GCM/NoPadding")
            c.init(Cipher.ENCRYPT_MODE, key)
            return c.iv + c.doFinal(plain)
        }

        fun gcmOpen(key: SecretKey, sealed: ByteArray): ByteArray {
            val c = Cipher.getInstance("AES/GCM/NoPadding")
            c.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, sealed, 0, 12))
            return c.doFinal(sealed, 12, sealed.size - 12)
        }
    }
}

/** The authenticator's account list, encrypted at rest. */
class Vault(private val file: File, private val box: SecretBox) {
    fun load(): List<Account> {
        if (!file.exists()) return emptyList()
        val json = String(box.open(file.readBytes()), Charsets.UTF_8)
        val arr = JSONArray(json)
        return (0 until arr.length()).map {
            val o = arr.getJSONObject(it)
            Account(
                o.getString("issuer"), o.getString("name"), Totp.base32Decode(o.getString("secret")) ?: ByteArray(0),
                Algorithm.parse(o.optString("algorithm", "SHA1")) ?: Algorithm.SHA1, o.optInt("digits", 6), o.optInt("period", 30),
            )
        }
    }

    fun save(accounts: List<Account>) {
        val arr = JSONArray()
        accounts.forEach {
            arr.put(JSONObject().put("issuer", it.issuer).put("name", it.name).put("secret", Totp.base32Encode(it.secret))
                .put("algorithm", it.algorithm.name).put("digits", it.digits).put("period", it.period))
        }
        file.parentFile?.mkdirs()
        val tmp = File(file.path + ".tmp")
        tmp.writeBytes(box.seal(arr.toString().toByteArray(Charsets.UTF_8)))
        if (!tmp.renameTo(file)) { file.delete(); tmp.renameTo(file) }
    }

    /** Adds the account; throws if it's already there. Returns the new list. */
    fun add(a: Account): List<Account> {
        val list = load()
        require(list.none { it == a }) { "${a.label} is already in the authenticator." }
        return (list + a).also(::save)
    }

    fun remove(index: Int): List<Account> = load().toMutableList().also { it.removeAt(index); save(it) }
}
