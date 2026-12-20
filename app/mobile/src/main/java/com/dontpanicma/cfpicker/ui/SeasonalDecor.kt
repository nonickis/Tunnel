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
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.runtime.withFrameNanos
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.DrawScope
import androidx.compose.ui.graphics.drawscope.rotate
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.dontpanicma.cfpicker.data.Decor
import com.dontpanicma.cfpicker.ui.tv.tvFocusRing
import java.util.Calendar
import kotlin.math.sin
import kotlin.random.Random

/** What falls across the screen this time of year. */
enum class Season(val title: String, val note: String) {
    WINTER("зима", "снежинки"),
    SPRING("весна", "лепестки"),
    SUMMER("лето", "искры"),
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

private fun snowflake(center: Offset, r: Float, paint: Color): DrawScope.() -> Unit = {
    val stroke = (r * 0.16f).coerceAtLeast(1f)
    for (arm in 0 until 6) {
        rotate(degrees = arm * 60f, pivot = center) {
            drawLine(
                paint,
                Offset(center.x, center.y),
                Offset(center.x, center.y - r),
                strokeWidth = stroke,
                cap = StrokeCap.Round,
            )
            val by = center.y - r * 0.62f
            drawLine(
                paint,
                Offset(center.x, by),
                Offset(center.x - r * 0.28f, by - r * 0.28f),
                strokeWidth = stroke,
                cap = StrokeCap.Round,
            )
            drawLine(
                paint,
                Offset(center.x, by),
                Offset(center.x + r * 0.28f, by - r * 0.28f),
                strokeWidth = stroke,
                cap = StrokeCap.Round,
            )
        }
    }
}

private fun petalPath(center: Offset, r: Float): Path = Path().apply {
    moveTo(center.x, center.y - r)
    quadraticBezierTo(
        center.x + r * 0.85f, center.y - r * 0.1f,
        center.x + r * 0.35f, center.y + r * 0.75f,
    )
    quadraticBezierTo(
        center.x, center.y + r,
        center.x - r * 0.35f, center.y + r * 0.75f,
    )
    quadraticBezierTo(
        center.x - r * 0.85f, center.y - r * 0.1f,
        center.x, center.y - r,
    )
    close()
}

private fun sparklePath(center: Offset, r: Float): Path = Path().apply {
    val k = r * 0.16f
    moveTo(center.x, center.y - r)
    quadraticBezierTo(center.x + k, center.y - k, center.x + r, center.y)
    quadraticBezierTo(center.x + k, center.y + k, center.x, center.y + r)
    quadraticBezierTo(center.x - k, center.y + k, center.x - r, center.y)
    quadraticBezierTo(center.x - k, center.y - k, center.x, center.y - r)
    close()
}

private fun leafPath(center: Offset, r: Float): Path = Path().apply {
    moveTo(center.x, center.y - r)
    cubicTo(
        center.x + r * 0.95f, center.y - r * 0.5f,
        center.x + r * 0.75f, center.y + r * 0.55f,
        center.x, center.y + r,
    )
    cubicTo(
        center.x - r * 0.75f, center.y + r * 0.55f,
        center.x - r * 0.95f, center.y - r * 0.5f,
        center.x, center.y - r,
    )
    close()
}

/** One shape of the season, turned by [rotation] around [center]. */
private fun DrawScope.drawSeasonShape(
    season: Season,
    center: Offset,
    radius: Float,
    paint: Color,
    rotation: Float,
) {
    rotate(degrees = rotation, pivot = center) {
        when (season) {
            Season.WINTER -> snowflake(center, radius, paint)()
            Season.SPRING -> drawPath(petalPath(center, radius), paint)
            Season.SUMMER -> drawPath(sparklePath(center, radius), paint)
            Season.AUTUMN -> {
                drawPath(leafPath(center, radius), paint)
                drawLine(
                    paint,
                    Offset(center.x, center.y - radius * 0.75f),
                    Offset(center.x, center.y + radius * 0.95f),
                    strokeWidth = (radius * 0.12f).coerceAtLeast(1f),
                    cap = StrokeCap.Round,
                )
            }
        }
    }
}

/**
 * Seasonal shapes falling over the screen. They take input out of the way and
 * stop drawing as soon as the screen is gone. About two dozen shapes is cheap,
 * so this does not show in the battery use.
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
                size = 3.5f + random.nextFloat() * 4.5f,
                speed = 0.012f + random.nextFloat() * 0.025f,
                sway = 0.4f + random.nextFloat() * 0.8f,
                phase = random.nextFloat() * 6.28f,
                alpha = 0.3f + random.nextFloat() * 0.35f,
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
        Season.WINTER -> Color(0xFF9CC2FF)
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
            drawSeasonShape(
                season = season,
                center = center,
                radius = radius,
                paint = paint,
                rotation = flake.spin + time * flake.turn,
            )
        }
    }
}

private const val BURST_SECONDS = 1.6f

private class BurstFlake(
    val x: Float,
    val drift: Float,
    val lift: Float,
    val size: Float,
    val delay: Float,
    val spin: Float,
    val turn: Float,
)

/**
 * A short burst of the season's shapes from the bottom of the screen. It plays
 * once per change of [trigger] and takes no input, so buttons under it still
 * work.
 */
@Composable
fun SeasonalBurst(trigger: Int, modifier: Modifier = Modifier) {
    val context = LocalContext.current
    val decor = remember { Decor.shared(context) }
    val season = remember { seasonOf(Calendar.getInstance().get(Calendar.MONTH)) }
    val flakes = remember(trigger) {
        val random = Random(trigger * 31 + 7)
        List(24) {
            BurstFlake(
                x = 0.2f + random.nextFloat() * 0.6f,
                drift = -0.35f + random.nextFloat() * 0.7f,
                lift = 0.55f + random.nextFloat() * 0.45f,
                size = 4f + random.nextFloat() * 5f,
                delay = random.nextFloat() * 0.25f,
                spin = random.nextFloat() * 360f,
                turn = -220f + random.nextFloat() * 440f,
            )
        }
    }
    var started by remember { mutableStateOf(false) }
    var time by remember { mutableFloatStateOf(0f) }
    LaunchedEffect(trigger) {
        time = 0f
        started = false
        if (trigger <= 0) return@LaunchedEffect
        started = true
        val start = withFrameNanos { it }
        while (true) {
            val now = withFrameNanos { it }
            val seconds = (now - start) / 1_000_000_000f
            if (seconds >= BURST_SECONDS) break
            time = seconds
        }
        started = false
    }
    if (!decor.enabled || !started) return
    val color = when (season) {
        Season.WINTER -> Color(0xFFBFD6FF)
        Season.SPRING -> Color(0xFFFF9EC4)
        Season.SUMMER -> Color(0xFFFFC857)
        Season.AUTUMN -> Color(0xFFE08A3C)
    }
    Canvas(modifier) {
        for (flake in flakes) {
            val t = ((time - flake.delay * BURST_SECONDS) / BURST_SECONDS).coerceIn(0f, 1f)
            if (t <= 0f || t >= 1f) continue
            val eased = 1f - (1f - t) * (1f - t)
            val center = Offset(
                (flake.x + flake.drift * eased) * size.width,
                (1.02f - flake.lift * eased) * size.height,
            )
            val radius = flake.size * density
            val paint = color.copy(alpha = (1f - t * t) * 0.9f)
            drawSeasonShape(
                season = season,
                center = center,
                radius = radius,
                paint = paint,
                rotation = flake.spin + time * flake.turn,
            )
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
