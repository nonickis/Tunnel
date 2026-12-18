package com.dontpanicma.cfpicker.ui

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.runtime.withFrameNanos
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.drawscope.rotate
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.dontpanicma.cfpicker.data.Decor
import com.dontpanicma.cfpicker.ui.tv.tvFocusRing
import java.util.Calendar
import kotlin.math.sin
import kotlin.random.Random

/** What falls behind the cards this time of year. */
enum class Season(val title: String, val note: String) {
    WINTER("зима", "снежинки"),
    SPRING("весна", "лепестки"),
    SUMMER("лето", "тёплые искры"),
    AUTUMN("осень", "листья"),
}

fun seasonOf(month: Int): Season = when (month) {
    Calendar.DECEMBER, Calendar.JANUARY, Calendar.FEBRUARY -> Season.WINTER
    Calendar.MARCH, Calendar.APRIL, Calendar.MAY -> Season.SPRING
    Calendar.JUNE, Calendar.JULY, Calendar.AUGUST -> Season.SUMMER
    else -> Season.AUTUMN
}

private class Flake(
    val x: Float,
    val y: Float,
    val size: Float,
    val speed: Float,
    val sway: Float,
    val phase: Float,
    val alpha: Float,
    val spin: Float,
    val turn: Float,
)

/**
 * Slow, sparse particles behind the content. They take input out of the way
 * and stop drawing as soon as the screen is gone. About two dozen shapes is
 * cheap, so this does not show in the battery use.
 */
@Composable
fun SeasonalBackdrop(modifier: Modifier = Modifier) {
    val context = LocalContext.current
    val decor = remember { Decor.shared(context) }
    if (!decor.enabled) return
    val season = remember { seasonOf(Calendar.getInstance().get(Calendar.MONTH)) }
    val flakes = remember(season) {
        val random = Random(season.ordinal * 97 + 11)
        List(20) {
            Flake(
                x = random.nextFloat(),
                y = random.nextFloat(),
                size = 2.5f + random.nextFloat() * 3.5f,
                speed = 0.012f + random.nextFloat() * 0.025f,
                sway = 0.4f + random.nextFloat() * 0.8f,
                phase = random.nextFloat() * 6.28f,
                alpha = 0.25f + random.nextFloat() * 0.3f,
                spin = random.nextFloat() * 360f,
                turn = -40f + random.nextFloat() * 80f,
            )
        }
    }
    var time by remember { mutableFloatStateOf(0f) }
    LaunchedEffect(season) {
        val start = withFrameNanos { it }
        while (true) {
            val now = withFrameNanos { it }
            time = (now - start) / 1_000_000_000f
        }
    }
    val color = when (season) {
        Season.WINTER -> Color(0xFF8FB8FF)
        Season.SPRING -> Color(0xFFFF9EC4)
        Season.SUMMER -> Color(0xFFFFC857)
        Season.AUTUMN -> Color(0xFFE08A3C)
    }
    Canvas(modifier) {
        for (flake in flakes) {
            val y = ((flake.y + time * flake.speed) % 1.12f) - 0.06f
            val x = flake.x + sin(time * flake.sway + flake.phase) * 0.035f
            val center = Offset(x * size.width, y * size.height)
            val radius = flake.size * density
            val paint = color.copy(alpha = flake.alpha)
            when (season) {
                Season.WINTER, Season.SUMMER ->
                    drawCircle(paint, radius = radius, center = center)
                Season.SPRING, Season.AUTUMN -> rotate(
                    degrees = flake.spin + time * flake.turn,
                    pivot = center,
                ) {
                    drawOval(
                        color = paint,
                        topLeft = Offset(center.x - radius, center.y - radius * 0.55f),
                        size = Size(radius * 2f, radius * 1.1f),
                    )
                }
            }
        }
    }
}

/** The switch in the settings tab that turns the decoration on and off. */
@Composable
fun SeasonDecorCard() {
    val context = LocalContext.current
    val decor = remember { Decor.shared(context) }
    val season = remember { seasonOf(Calendar.getInstance().get(Calendar.MONTH)) }
    SectionCard("Сезонный декор") {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Column(Modifier.weight(1f).padding(end = 8.dp)) {
                Text(
                    text = "Украшения на фоне",
                    style = MaterialTheme.typography.bodyLarge,
                    fontWeight = FontWeight.Medium,
                )
                Text(
                    text = "Сейчас ${season.title}: ${season.note}. Только при открытом приложении.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            Switch(
                checked = decor.enabled,
                onCheckedChange = { decor.save(it) },
                modifier = Modifier.tvFocusRing(radius = 20.dp),
            )
        }
    }
}
