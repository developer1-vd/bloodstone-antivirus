package dev.bloodstone.av.core

import com.google.zxing.BarcodeFormat
import com.google.zxing.BinaryBitmap
import com.google.zxing.DecodeHintType
import com.google.zxing.LuminanceSource
import com.google.zxing.MultiFormatReader
import com.google.zxing.NotFoundException
import com.google.zxing.RGBLuminanceSource
import com.google.zxing.common.HybridBinarizer

/** QR decoding from ARGB pixels (screenshots, photos, clipboard images). Pure JVM, no Android types. */
object QrDecode {
    private val hints = mapOf(
        DecodeHintType.POSSIBLE_FORMATS to listOf(BarcodeFormat.QR_CODE),
        DecodeHintType.TRY_HARDER to true,
    )

    /** Returns the decoded text, or throws IllegalArgumentException with a friendly message. */
    fun decode(width: Int, height: Int, argb: IntArray): String {
        val src: LuminanceSource = RGBLuminanceSource(width, height, argb)
        // Normal, then inverted (light-on-dark QR codes from dark-mode screenshots).
        for (s in listOf(src, src.invert())) {
            try {
                return MultiFormatReader().decode(BinaryBitmap(HybridBinarizer(s)), hints).text
            } catch (_: NotFoundException) {
            } catch (_: com.google.zxing.ReaderException) {
            }
        }
        throw IllegalArgumentException("No QR code found in this image. Try a sharper screenshot of just the code.")
    }
}
