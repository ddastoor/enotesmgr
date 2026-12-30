package com.ddastoor.enotesmgr.ui.main

import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.Immutable
import androidx.compose.runtime.remember
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.ParagraphStyle
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.OffsetMapping
import androidx.compose.ui.text.input.TransformedText
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.text.style.TextDecoration
import androidx.compose.ui.unit.sp
import com.ddastoor.enotesmgr.core.richtext.LineBlockKind
import com.ddastoor.enotesmgr.core.richtext.RichTextSpanCodec
import com.ddastoor.enotesmgr.core.richtext.RichTextSpanDocument
import com.ddastoor.enotesmgr.ui.theme.LocalENotesExtendedColors
import com.ddastoor.enotesmgr.ui.theme.NoteFontScale

/**
 * Immutable Material 3 theme color and typography palette consumed by [WysiwygVisualTransformation].
 */
@Immutable
data class WysiwygPalette(
    val primary: Color,
    val onSurface: Color,
    val outline: Color,
    val monoBackground: Color,
    val secretBackground: Color,
    val secretText: Color,
    val findHighlightBackground: Color,
    val checkedTextColor: Color,
    val baseFontSizeSp: Float = 16f,
)

/**
 * Build and remember a [WysiwygPalette] derived from the active Material 3 color scheme,
 * [LocalENotesExtendedColors], and user [NoteFontScale].
 */
@Composable
fun rememberWysiwygPalette(fontScale: NoteFontScale): WysiwygPalette {
    val colorScheme = MaterialTheme.colorScheme
    val extended = LocalENotesExtendedColors.current
    val baseSp = fontScale.bodySp.value
    return remember(colorScheme, extended, baseSp) {
        WysiwygPalette(
            primary = colorScheme.primary,
            onSurface = colorScheme.onSurface,
            outline = colorScheme.outline,
            monoBackground = colorScheme.surfaceVariant,
            secretBackground = extended.sensitiveContainer,
            secretText = extended.onSensitiveContainer,
            findHighlightBackground = extended.sensitive.copy(alpha = 0.35f),
            checkedTextColor = colorScheme.onSurfaceVariant,
            baseFontSizeSp = baseSp,
        )
    }
}

/**
 * Identity-mapped Compose [VisualTransformation] that projects a [RichTextSpanDocument] onto
 * live WYSIWYG [AnnotatedString] styling inside a single native `BasicTextField` with zero
 * raw markdown markers.
 */
data class WysiwygVisualTransformation(
    val document: RichTextSpanDocument,
    val palette: WysiwygPalette,
    val findQuery: String = "",
) : VisualTransformation {
    override fun filter(text: AnnotatedString): TransformedText {
        if (text.text != document.text) {
            return TransformedText(text, OffsetMapping.Identity)
        }
        val styled = buildWysiwygAnnotatedString(
            document = document,
            palette = palette,
            findQuery = findQuery,
        )
        return TransformedText(styled, OffsetMapping.Identity)
    }
}

/**
 * Build the WYSIWYG [AnnotatedString] for [document] using [palette] and optional case-insensitive
 * [findQuery] highlight overlays. Safe for direct JVM unit testing.
 */
fun buildWysiwygAnnotatedString(
    document: RichTextSpanDocument,
    palette: WysiwygPalette,
    findQuery: String = "",
): AnnotatedString {
    val text = document.text
    if (text.isEmpty()) return AnnotatedString("")

    val baseSp = palette.baseFontSizeSp.coerceAtLeast(10f)

    // Precompute line boundaries and checked-checklist membership once in O(N).
    val lineStarts = ArrayList<Int>()
    val lineEnds = ArrayList<Int>()
    var scanStart = 0
    for (i in text.indices) {
        if (text[i] == '\n') {
            lineStarts.add(scanStart)
            lineEnds.add(i)
            scanStart = i + 1
        }
    }
    lineStarts.add(scanStart)
    lineEnds.add(text.length)

    val lineCount = lineStarts.size
    val checkedLineFlags = BooleanArray(lineCount)

    return buildAnnotatedString {
        append(text)

        // 1. Line-level visual styling (headings, dividers, bullets, checklists).
        for (li in 0 until lineCount) {
            val lStart = lineStarts[li]
            val lEnd = lineEnds[li]
            if (lStart >= lEnd) continue

            val kind = document.lineKinds.getOrElse(li) { LineBlockKind.Paragraph }
            when (kind) {
                LineBlockKind.Divider -> {
                    addStyle(
                        style = SpanStyle(
                            color = palette.outline,
                            letterSpacing = 1.sp,
                        ),
                        start = lStart,
                        end = lEnd,
                    )
                }
                is LineBlockKind.Heading -> {
                    val scale = when (kind.level) {
                        1 -> 1.50f
                        2 -> 1.28f
                        3 -> 1.14f
                        else -> 1.05f
                    }
                    val lineHeightMultiplier = when (kind.level) {
                        1 -> 1.30f
                        2 -> 1.32f
                        3 -> 1.34f
                        else -> 1.35f
                    }
                    val headingSp = baseSp * scale
                    addStyle(
                        style = SpanStyle(
                            fontSize = headingSp.sp,
                            fontWeight = FontWeight.Bold,
                        ),
                        start = lStart,
                        end = lEnd,
                    )
                    // Non-overlapping ParagraphStyle ONLY on non-empty heading lines (lStart < lEnd).
                    addStyle(
                        style = ParagraphStyle(
                            lineHeight = (headingSp * lineHeightMultiplier).sp,
                        ),
                        start = lStart,
                        end = lEnd,
                    )
                }
                LineBlockKind.Paragraph -> {
                    val hasBullet = text.startsWith(RichTextSpanCodec.BULLET_PREFIX, lStart)
                    val hasUnchecked = text.startsWith(RichTextSpanCodec.CHECKBOX_UNCHECKED_PREFIX, lStart)
                    val hasChecked = text.startsWith(RichTextSpanCodec.CHECKBOX_CHECKED_PREFIX, lStart)

                    if (hasBullet || hasUnchecked || hasChecked) {
                        val prefixEnd = (lStart + 2).coerceAtMost(lEnd)
                        addStyle(
                            style = SpanStyle(
                                color = palette.primary,
                                fontWeight = FontWeight.Bold,
                            ),
                            start = lStart,
                            end = prefixEnd,
                        )
                    }

                    if (hasChecked) {
                        checkedLineFlags[li] = true
                        val bodyStart = lStart + 2
                        if (bodyStart < lEnd) {
                            addStyle(
                                style = SpanStyle(
                                    color = palette.checkedTextColor,
                                    textDecoration = TextDecoration.LineThrough,
                                ),
                                start = bodyStart,
                                end = lEnd,
                            )
                        }
                    }
                }
            }
        }

        // 2. Inline span styles (bold, italic, underline, mono, masked secret pill, safe link).
        var lineCursor = 0
        for (span in document.spans) {
            val s = span.start.coerceIn(0, text.length)
            val e = span.end.coerceIn(0, text.length)
            if (s >= e) continue
            val fmt = span.format.normalized()
            if (fmt.isPlain) continue

            if (lineStarts[lineCursor] > s) {
                lineCursor = 0
            }
            while (lineCursor + 1 < lineCount && lineEnds[lineCursor] < s) {
                lineCursor++
            }
            val isOnCheckedLine = checkedLineFlags[lineCursor]
            val hasLink = !fmt.isMasked && fmt.linkHref != null
            val hasUnderline = fmt.underline || hasLink

            val decoration: TextDecoration? = when {
                hasUnderline && isOnCheckedLine -> TextDecoration.combine(
                    listOf(TextDecoration.Underline, TextDecoration.LineThrough),
                )
                hasUnderline -> TextDecoration.Underline
                isOnCheckedLine -> TextDecoration.LineThrough
                else -> null
            }

            val fgColor = when {
                fmt.isMasked -> palette.secretText
                hasLink -> palette.primary
                else -> Color.Unspecified
            }

            val bgColor = when {
                fmt.isMasked -> palette.secretBackground
                fmt.mono -> palette.monoBackground
                else -> Color.Unspecified
            }

            addStyle(
                style = SpanStyle(
                    color = fgColor,
                    fontWeight = if (fmt.bold) FontWeight.Bold else null,
                    fontStyle = if (fmt.italic) FontStyle.Italic else null,
                    fontFamily = if (fmt.mono) FontFamily.Monospace else null,
                    background = bgColor,
                    textDecoration = decoration,
                ),
                start = s,
                end = e,
            )
        }

        // 3. In-note Find highlights (case-insensitive non-overlapping matches).
        if (findQuery.isNotEmpty()) {
            var pos = 0
            val qLen = findQuery.length
            while (pos <= text.length - qLen) {
                val hit = text.indexOf(findQuery, startIndex = pos, ignoreCase = true)
                if (hit < 0) break
                val hitEnd = (hit + qLen).coerceAtMost(text.length)
                if (hitEnd > hit) {
                    addStyle(
                        style = SpanStyle(background = palette.findHighlightBackground),
                        start = hit,
                        end = hitEnd,
                    )
                }
                pos = hit + qLen
            }
        }
    }
}

/**
 * Compute the 0-based `(lineIndex, column)` for a character [offset] in [text].
 * Used by the editor pane to detect direct taps on column `0..1` of a `"☐ "` / `"☑ "`
 * checklist prefix and toggle completion inline.
 */
fun lineIndexAndColumnAtOffset(text: String, offset: Int): Pair<Int, Int> {
    val clamped = offset.coerceIn(0, text.length)
    var lineIndex = 0
    var lineStart = 0
    var i = 0
    while (i < clamped) {
        if (text[i] == '\n') {
            lineIndex++
            lineStart = i + 1
        }
        i++
    }
    return lineIndex to (clamped - lineStart)
}
