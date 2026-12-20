package com.dontpanicma.cfpicker.ui

import android.graphics.Bitmap
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.unit.dp
import com.google.zxing.BarcodeFormat
import com.google.zxing.EncodeHintType
import com.google.zxing.qrcode.QRCodeWriter
import com.google.zxing.qrcode.decoder.ErrorCorrectionLevel

/**
 * A QR code for a share link, drawn white-on-white space so any scanner app reads
 * it. Encoded at 640 px and scaled down by Compose, which keeps the modules crisp.
 */
@Composable
fun QrCode(content: String, modifier: Modifier = Modifier, size: Int? = null) {
    val configuration = LocalConfiguration.current
    val compact = configuration.screenWidthDp < 340 || configuration.screenHeightDp < 520
    val side = size ?: if (compact) {
        minOf(
            220,
            (configuration.screenWidthDp * 0.6f).toInt(),
            (configuration.screenHeightDp * 0.32f).toInt(),
        ).coerceAtLeast(96)
    } else {
        220
    }
    val bitmap = remember(content) { runCatching { encode(content) }.getOrNull() }
    if (bitmap == null) {
        Text(
            text = "Ссылка слишком длинная для QR-кода — отправьте её текстом.",
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        return
    }
    Box(
        modifier = modifier
            .background(Color.White, RoundedCornerShape(20.dp))
            .padding(if (compact) 8.dp else 12.dp),
    ) {
        Image(
            bitmap = bitmap.asImageBitmap(),
            contentDescription = "QR-код ссылки",
            modifier = Modifier.size(side.dp),
        )
    }
}

private fun encode(content: String): Bitmap {
    val matrix = QRCodeWriter().encode(
        content,
        BarcodeFormat.QR_CODE,
        QR_PIXELS,
        QR_PIXELS,
        mapOf(
            EncodeHintType.MARGIN to 1,
            // Long pool payloads need the larger capacity of level L to fit.
            EncodeHintType.ERROR_CORRECTION to if (content.length > 1200) ErrorCorrectionLevel.L else ErrorCorrectionLevel.M,
            EncodeHintType.CHARACTER_SET to "UTF-8",
        ),
    )
    val pixels = IntArray(matrix.width * matrix.height)
    for (y in 0 until matrix.height) {
        for (x in 0 until matrix.width) {
            pixels[y * matrix.width + x] = if (matrix.get(x, y)) BLACK else WHITE
        }
    }
    return Bitmap.createBitmap(matrix.width, matrix.height, Bitmap.Config.ARGB_8888).apply {
        setPixels(pixels, 0, matrix.width, 0, 0, matrix.width, matrix.height)
    }
}

private const val QR_PIXELS = 1024
private const val BLACK = 0xFF111111.toInt()
private const val WHITE = 0xFFFFFFFF.toInt()
