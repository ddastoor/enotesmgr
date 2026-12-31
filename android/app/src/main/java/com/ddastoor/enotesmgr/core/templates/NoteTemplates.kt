package com.ddastoor.enotesmgr.core.templates

import com.ddastoor.enotesmgr.core.diff.LineDiff
import com.ddastoor.enotesmgr.core.richtext.HtmlCodec
import com.ddastoor.enotesmgr.core.smart.SmartNoteParser
import com.ddastoor.enotesmgr.data.model.CustomTemplateEntry
import java.nio.charset.StandardCharsets
import java.security.SecureRandom
import java.time.Instant

data class NoteTemplate(
    val id: String,
    val name: String,
    val description: String,
    val html: String,
    val isCustom: Boolean = false,
)

data class TemplateSecretReport(
    val hasSecrets: Boolean,
    val warnings: List<String>,
    val count: Int,
)

sealed interface TemplateValidationResult {
    data class Valid(val template: CustomTemplateEntry) : TemplateValidationResult
    data class Invalid(val error: String) : TemplateValidationResult
}

data class TemplateFromNoteResult(
    val validation: TemplateValidationResult,
    val secretReportBeforeStrip: TemplateSecretReport,
    val strippedSecrets: Boolean,
)

/**
 * Built-in structured note templates, extended presets, and custom template secret-guard,
 * secret-stripping, validation, normalization, and instantiation helpers matching
 * `www/js/lib/templates.js`.
 */
object NoteTemplates {
    const val MAX_CUSTOM_TEMPLATES: Int = 25
    const val MAX_CUSTOM_TEMPLATE_BYTES: Int = 16_384
    const val MAX_CUSTOM_TEMPLATE_NAME_LEN: Int = 60

    /**
     * Exact 5 canonical Web built-in templates matching `www/js/lib/templates.js#NOTE_TEMPLATES` verbatim.
     */
    val ALL: List<NoteTemplate> = listOf(
        NoteTemplate(
            id = "login",
            name = "Login / Account",
            description = "Website, username, masked password, 2FA / recovery, and notes",
            html = listOf(
                "<h3>Login / Account</h3>",
                "<div><strong>Website:</strong> https://</div>",
                "<div><strong>Username:</strong> </div>",
                "<div><strong>Password:</strong> <span class=\"secret-mask\">••••••••••••</span></div>",
                "<div><strong>2FA / Recovery:</strong> <span class=\"secret-mask\">backup-code</span></div>",
                "<div><strong>Notes:</strong> </div>",
            ).joinToString("\n"),
        ),
        NoteTemplate(
            id = "bank",
            name = "Bank / Credit Card",
            description = "Institution, masked account or card number, expiry, CVV / PIN, support",
            html = listOf(
                "<h3>Bank / Credit Card</h3>",
                "<div><strong>Institution:</strong> </div>",
                "<div><strong>Account / Card #:</strong> <span class=\"secret-mask\">0000 0000 0000 0000</span></div>",
                "<div><strong>Expiry:</strong> MM/YY</div>",
                "<div><strong>CVV / PIN:</strong> <span class=\"secret-mask\">000</span></div>",
                "<div><strong>Support Phone:</strong> </div>",
                "<div><strong>Notes:</strong> </div>",
            ).joinToString("\n"),
        ),
        NoteTemplate(
            id = "server",
            name = "Server / API Key",
            description = "Host / endpoint, username, masked monospace API key / token, and notes",
            html = listOf(
                "<h3>Server / API Key</h3>",
                "<div><strong>Host / Endpoint:</strong> <code class=\"mono-inline\">https://api.example.com</code></div>",
                "<div><strong>Username:</strong> <code class=\"mono-inline\">admin</code></div>",
                "<div><strong>API Key / Token:</strong> <span class=\"secret-mask\"><code class=\"mono-inline\">token-placeholder</code></span></div>",
                "<div><strong>Notes:</strong> </div>",
            ).joinToString("\n"),
        ),
        NoteTemplate(
            id = "identity",
            name = "ID / Passport",
            description = "Document type, masked number, issued and expiry dates, and notes",
            html = listOf(
                "<h3>ID / Passport</h3>",
                "<div><strong>Document Type:</strong> Passport</div>",
                "<div><strong>Number:</strong> <span class=\"secret-mask\">A00000000</span></div>",
                "<div><strong>Issued:</strong> YYYY-MM-DD</div>",
                "<div><strong>Expires:</strong> YYYY-MM-DD</div>",
                "<div><strong>Notes:</strong> </div>",
            ).joinToString("\n"),
        ),
        NoteTemplate(
            id = "recovery",
            name = "Recovery Kit",
            description = "Service, account, and interactive backup code checklist",
            html = listOf(
                "<h3>Recovery Kit</h3>",
                "<div><strong>Service:</strong> </div>",
                "<div><strong>Account:</strong> </div>",
                "<div><strong>Backup Codes:</strong></div>",
                "<div class=\"checklist-row\"><input type=\"checkbox\" class=\"checklist-box\" /> <code class=\"mono-inline\">code-1</code></div>",
                "<div class=\"checklist-row\"><input type=\"checkbox\" class=\"checklist-box\" /> <code class=\"mono-inline\">code-2</code></div>",
                "<div class=\"checklist-row\"><input type=\"checkbox\" class=\"checklist-box\" /> <code class=\"mono-inline\">code-3</code></div>",
                "<div class=\"checklist-row\"><input type=\"checkbox\" class=\"checklist-box\" /> <code class=\"mono-inline\">code-4</code></div>",
                "<div class=\"checklist-row\"><input type=\"checkbox\" class=\"checklist-box\" /> <code class=\"mono-inline\">code-5</code></div>",
                "<div><strong>Notes:</strong> </div>",
            ).joinToString("\n"),
        ),
    )

    /**
     * Additional optional structured presets (Wi-Fi Network, Software License, Bank Account,
     * Quick Scratchpad) using the same Web-compatible HTML schema.
     */
    val EXTENDED_PRESETS: List<NoteTemplate> = listOf(
        NoteTemplate(
            id = "wifi",
            name = "Wi-Fi Network",
            description = "SSID, masked passphrase, security mode, and router admin details",
            html = listOf(
                "<h3>Wi-Fi Network</h3>",
                "<div><strong>SSID:</strong> </div>",
                "<div><strong>Password:</strong> <span class=\"secret-mask\">••••••••••••</span></div>",
                "<div><strong>Security:</strong> WPA</div>",
                "<div><strong>Hidden:</strong> No</div>",
                "<div><strong>Router Admin URL:</strong> https://192.168.1.1</div>",
                "<div><strong>Notes:</strong> </div>",
            ).joinToString("\n"),
        ),
        NoteTemplate(
            id = "license",
            name = "Software License",
            description = "Product, registered email, masked license key, and renewal date",
            html = listOf(
                "<h3>Software License</h3>",
                "<div><strong>Product:</strong> </div>",
                "<div><strong>Registered Email:</strong> </div>",
                "<div><strong>License Key:</strong> <span class=\"secret-mask\"><code class=\"mono-inline\">XXXX-XXXX-XXXX-XXXX</code></span></div>",
                "<div><strong>Renewal:</strong> YYYY-MM-DD</div>",
                "<div><strong>Notes:</strong> </div>",
            ).joinToString("\n"),
        ),
        NoteTemplate(
            id = "bank_account",
            name = "Bank Account",
            description = "Bank name, masked account number, routing / IFSC, branch, and helpline",
            html = listOf(
                "<h3>Bank Account</h3>",
                "<div><strong>Bank:</strong> </div>",
                "<div><strong>Account Number:</strong> <span class=\"secret-mask\">0000 0000 0000 0000</span></div>",
                "<div><strong>IFSC / Routing:</strong> </div>",
                "<div><strong>Customer ID:</strong> </div>",
                "<div><strong>Support Phone:</strong> </div>",
                "<div><strong>Notes:</strong> </div>",
            ).joinToString("\n"),
        ),
        NoteTemplate(
            id = "scratchpad",
            name = "Quick Scratchpad",
            description = "Lightweight scratchpad with checklist and freeform notes",
            html = listOf(
                "<h3>Quick Scratchpad</h3>",
                "<div class=\"checklist-row\"><input type=\"checkbox\" class=\"checklist-box\" /> </div>",
                "<div><strong>Notes:</strong> </div>",
            ).joinToString("\n"),
        ),
    )

    val ALL_PRESETS: List<NoteTemplate> = ALL + EXTENDED_PRESETS

    val BUILTIN_TEMPLATE_IDS: Set<String> = ALL.map { it.id }.toSet()

    private val SAFE_TEMPLATE_ID_RE = Regex("^[A-Za-z0-9_-]{1,80}$")
    private val OTPAUTH_TOTP_RE = Regex("(?<![A-Za-z0-9])otpauth://totp/[^\\s<>\"'`]+", RegexOption.IGNORE_CASE)
    private val INLINE_PIPE_MASK_RE = Regex("\\|\\|([^\\r\\n|]+?)\\|\\|")
    private val TEMPLATE_SECRET_LABEL_RE =
        Regex("\\b(?:password|passphrase|passcode|passwd|pwd|pass|pin|api\\s*key|secret|token|cvv|cvc|private\\s*key|license\\s*key)\\b", RegexOption.IGNORE_CASE)
    private val TEMPLATE_SECRET_EXCLUDED_LABEL_RE =
        Regex("\\b(?:hint|question|policy|expiry|expires|expiration|manager|reset|url|website|link)\\b", RegexOption.IGNORE_CASE)
    private val TEMPLATE_TOTP_LABEL_RE = Regex("\\b(?:totp|2fa|otp|authenticator)\\b", RegexOption.IGNORE_CASE)
    private val TEMPLATE_CARD_LABEL_RE =
        Regex("\\b(?:card|visa|master\\s*card|amex|american\\s+express|rupay|debit|credit|diners|discover|maestro)\\b", RegexOption.IGNORE_CASE)
    private val TEMPLATE_CVV_LABEL_RE = Regex("\\b(?:cvv|cvc)\\b", RegexOption.IGNORE_CASE)
    private val TEMPLATE_PAN_EXCLUDE_RE = Regex("\\bpan(?:\\s+card)?\\b", RegexOption.IGNORE_CASE)
    private val CONTROL_RUN_RE = Regex("[\\u0000-\\u001f\\u007f]+")
    private val KV_LINE_RE = Regex("^([^:=\\n]{1,48}?)\\s*([:=])\\s*(.+)$")
    private val SCHEME_LINE_PREFIX_RE =
        Regex("^(?:https?|ftp|mailto|tel|upi|otpauth|javascript|data|blob|vbscript):", RegexOption.IGNORE_CASE)
    private val TIME_KEY_RE = Regex("^\\d{1,2}$")
    private val TIME_VAL_RE = Regex("^\\d{2}")
    private val HEX_LOWER = "0123456789abcdef".toCharArray()

    private val BLOCK_SPLIT_TAGS: Set<String> = setOf(
        "address", "article", "aside", "blockquote", "dd", "details", "dialog",
        "div", "dl", "dt", "fieldset", "figcaption", "figure", "footer", "form",
        "h1", "h2", "h3", "h4", "h5", "h6", "header", "hgroup", "hr", "li",
        "main", "nav", "ol", "p", "pre", "section", "table", "tbody", "td",
        "tfoot", "th", "thead", "tr", "ul",
    )

    private val VOID_TAGS: Set<String> = setOf("br", "hr", "img", "input")

    private val TEMPLATE_PLACEHOLDER_EXACT: Set<String> = setOf(
        "secret",
        "password",
        "passcode",
        "passphrase",
        "pin",
        "cvv",
        "cvc",
        "token",
        "api-key",
        "apikey",
        "backup-code",
        "backup-codes",
        "recovery-code",
        "token-placeholder",
        "placeholder",
        "your-2fa-secret",
        "tbd",
        "todo",
        "n/a",
        "na",
        "none",
        "mm/yy",
        "yyyy-mm-dd",
        "a00000000",
        "xxxx",
        "xxxx xxxx xxxx xxxx",
        "0000 0000 0000 0000",
        "0000-0000-0000-0000",
    )

    fun byId(id: String): NoteTemplate? =
        ALL.firstOrNull { it.id == id } ?: EXTENDED_PRESETS.firstOrNull { it.id == id }

    fun byId(id: String, customTemplates: List<CustomTemplateEntry>): NoteTemplate? {
        byId(id)?.let { return it }
        val custom = customTemplates.firstOrNull { it.id == id } ?: return null
        return NoteTemplate(
            id = custom.id,
            name = custom.name,
            description = "Custom template",
            html = custom.html,
            isCustom = true,
        )
    }

    /**
     * Combine built-in templates with normalized custom templates for picker UIs.
     */
    fun listAllTemplates(
        customTemplates: List<CustomTemplateEntry> = emptyList(),
        includeExtendedPresets: Boolean = false,
    ): List<NoteTemplate> {
        val base = if (includeExtendedPresets) ALL_PRESETS else ALL
        val safeCustom = normalizeCustomTemplates(customTemplates).map { c ->
            NoteTemplate(
                id = c.id,
                name = c.name,
                description = "Custom template",
                html = c.html,
                isCustom = true,
            )
        }
        return base + safeCustom
    }

    /**
     * Inspect note HTML/text for likely live secrets before saving as a reusable custom template.
     * Detects non-placeholder `.secret-mask` spans, `||...||` masks, labeled passwords/PINs/API keys/CVVs,
     * `otpauth://totp/` URIs or labeled Base32 2FA seeds, and 13–19 digit payment cards.
     * Never includes actual secret values inside [TemplateSecretReport.warnings].
     */
    fun detectTemplateSecrets(html: String?): TemplateSecretReport {
        if (html.isNullOrBlank()) {
            return TemplateSecretReport(hasSecrets = false, warnings = emptyList(), count = 0)
        }

        val warnings = LinkedHashSet<String>()
        val counted = HashSet<String>()
        var count = 0

        fun recordValue(valStr: String, warningMsg: String) {
            val key = valStr.trim()
            if (key.isEmpty()) return
            warnings.add(warningMsg)
            if (counted.add(key)) count++
        }

        // 1. Non-placeholder .secret-mask spans
        for (span in findSecretMaskSpans(html)) {
            val value = span.text
            if (isTemplatePlaceholder(value)) continue
            if (Regex("^otpauth://totp/", RegexOption.IGNORE_CASE).containsMatchIn(value)) {
                recordValue(value, "Contains a 2FA / TOTP secret")
            } else {
                recordValue(value, "Contains masked secret value(s)")
            }
        }

        // 2. Scan clean lines (inline ||...||, 2FA, cards/CVVs, labeled passwords/PINs/API keys)
        for (line in LineDiff.htmlToDiffLines(html)) {
            if (line.isEmpty()) continue

            for (pm in INLINE_PIPE_MASK_RE.findAll(line)) {
                val inner = pm.groupValues[1].trim()
                if (isTemplatePlaceholder(inner)) continue
                if (Regex("^otpauth://totp/", RegexOption.IGNORE_CASE).containsMatchIn(inner)) {
                    recordValue(inner, "Contains a 2FA / TOTP secret")
                } else {
                    recordValue(inner, "Contains masked secret value(s)")
                }
            }

            val totpSpec = SmartNoteParser.parseTotpLine(line)
            if (totpSpec != null && !isTemplatePlaceholder(totpSpec.raw)) {
                recordValue(totpSpec.raw.ifEmpty { totpSpec.secret }, "Contains a 2FA / TOTP secret")
                continue
            }

            val kv = splitKeyValue(line)
            val cardCandidate = SmartNoteParser.detectCardCandidate(line)
            if (cardCandidate != null && cardCandidate.luhnValid && !isTemplatePlaceholder(cardCandidate.rawDigits)) {
                recordValue(cardCandidate.rawDigits, "Contains a payment card number or CVV")
                continue
            }

            if (kv != null && TEMPLATE_CARD_LABEL_RE.containsMatchIn(kv.first) && !TEMPLATE_PAN_EXCLUDE_RE.containsMatchIn(kv.first)) {
                val cleanCardVal = unwrapPipeMask(kv.second)
                val cardDigits = cleanCardVal.replace(Regex("\\D+"), "")
                if (cardDigits.length in 13..19 && !Regex("^0+$").matches(cardDigits)) {
                    recordValue(cardDigits, "Contains a payment card number or CVV")
                    continue
                }
            }

            if (kv != null && TEMPLATE_CVV_LABEL_RE.containsMatchIn(kv.first)) {
                val cleanCvv = unwrapPipeMask(kv.second)
                if (!isTemplatePlaceholder(cleanCvv) && Regex("\\d{3,4}").containsMatchIn(cleanCvv)) {
                    recordValue(cleanCvv, "Contains a payment card number or CVV")
                    continue
                }
            }

            if (kv != null &&
                TEMPLATE_SECRET_LABEL_RE.containsMatchIn(kv.first) &&
                !TEMPLATE_SECRET_EXCLUDED_LABEL_RE.containsMatchIn(kv.first)
            ) {
                val valStr = unwrapPipeMask(kv.second)
                if (Regex("^(?:https?|ftp|mailto|tel|upi):", RegexOption.IGNORE_CASE).containsMatchIn(valStr)) {
                    continue
                }
                if (!isTemplatePlaceholder(valStr)) {
                    recordValue(valStr, "Contains labeled password, PIN, or API key value(s)")
                }
            }
        }

        return TemplateSecretReport(
            hasSecrets = count > 0,
            warnings = warnings.toList(),
            count = count,
        )
    }

    /**
     * Strip detected live secrets from note HTML so it can be safely saved as a reusable
     * custom template, preserving structure and safe placeholders.
     */
    fun stripTemplateSecrets(html: String?): String {
        if (html.isNullOrEmpty()) return ""
        var result = html

        // 1. Replace any otpauth://totp/... URI first
        result = OTPAUTH_TOTP_RE.replace(result, "your-2fa-secret")

        // 2. Replace non-placeholder .secret-mask spans
        val maskSpans = findSecretMaskSpans(result)
        if (maskSpans.isNotEmpty()) {
            val rebuilt = StringBuilder(result.length)
            var cursor = 0
            for (span in maskSpans) {
                rebuilt.append(result, cursor, span.start)
                if (isTemplatePlaceholder(span.text)) {
                    rebuilt.append(result, span.start, span.end)
                } else {
                    val codeWrap = Regex("^\\s*(<code\\b[^>]*>)([\\s\\S]*?)(</code\\s*>)\\s*$", RegexOption.IGNORE_CASE)
                        .matchEntire(span.innerHtml)
                    val cardCand = SmartNoteParser.detectCardCandidate(span.text)
                    val placeholder = if (cardCand != null && cardCand.luhnValid) {
                        "0000 0000 0000 0000"
                    } else {
                        "••••••••••••"
                    }
                    if (codeWrap != null) {
                        rebuilt.append(span.openTag)
                            .append(codeWrap.groupValues[1])
                            .append(placeholder)
                            .append(codeWrap.groupValues[3])
                            .append(span.closeTag)
                    } else {
                        rebuilt.append(span.openTag).append(placeholder).append(span.closeTag)
                    }
                }
                cursor = span.end
            }
            rebuilt.append(result, cursor, result.length)
            result = rebuilt.toString()
        }

        // 3. Replace legacy inline ||...|| masks with semantic <span class="secret-mask"> HTML spans
        result = INLINE_PIPE_MASK_RE.replace(result) { m ->
            val inner = m.groupValues[1]
            if (isTemplatePlaceholder(inner)) {
                "<span class=\"secret-mask\">$inner</span>"
            } else {
                "<span class=\"secret-mask\">••••••••••••</span>"
            }
        }

        // 4. Replace remaining labeled secret lines (Password:, 2FA:, PIN:, Card:, CVV:, API Key:) & raw Luhn cards
        result = replaceLineSecretsInHtml(result)
        return result
    }

    /**
     * Validate and sanitize a candidate custom template matching `www/js/lib/templates.js#validateCustomTemplate`.
     */
    fun validateCustomTemplate(
        name: String?,
        html: String?,
        existingTemplates: List<CustomTemplateEntry> = emptyList(),
        id: String? = null,
        createdAt: String? = null,
        random: SecureRandom = SecureRandom(),
    ): TemplateValidationResult {
        val cleanName = CONTROL_RUN_RE.replace(name ?: "", " ").trim()
        if (cleanName.isEmpty()) {
            return TemplateValidationResult.Invalid("Template name is required.")
        }
        if (cleanName.length > MAX_CUSTOM_TEMPLATE_NAME_LEN) {
            return TemplateValidationResult.Invalid(
                "Template name must be $MAX_CUSTOM_TEMPLATE_NAME_LEN characters or fewer.",
            )
        }

        val sanitizedHtml = HtmlCodec.sanitizeHtml(html ?: "").trim()
        if (sanitizedHtml.isEmpty()) {
            return TemplateValidationResult.Invalid("Template content cannot be empty.")
        }

        val visibleCheck = SmartNoteParser.stripTagsAndDecode(
            sanitizedHtml.replace(Regex("<(?:img|audio|input)\\b[^>]*>", RegexOption.IGNORE_CASE), " MEDIA "),
        ).trim()
        if (visibleCheck.isEmpty()) {
            return TemplateValidationResult.Invalid("Template content cannot be empty.")
        }

        val byteLength = sanitizedHtml.toByteArray(StandardCharsets.UTF_8).size
        if (byteLength > MAX_CUSTOM_TEMPLATE_BYTES) {
            return TemplateValidationResult.Invalid(
                "Template exceeds maximum size of $MAX_CUSTOM_TEMPLATE_BYTES bytes.",
            )
        }

        val resolvedId: String
        if (!id.isNullOrBlank()) {
            val trimmedId = id.trim()
            if (!SAFE_TEMPLATE_ID_RE.matches(trimmedId)) {
                return TemplateValidationResult.Invalid("Invalid template ID.")
            }
            if (trimmedId in BUILTIN_TEMPLATE_IDS) {
                return TemplateValidationResult.Invalid("Cannot overwrite a built-in template ID.")
            }
            resolvedId = trimmedId
        } else {
            resolvedId = generateCustomTemplateId(random)
        }

        val existingMatch = existingTemplates.firstOrNull { it.id == resolvedId }
        if (existingMatch == null && existingTemplates.size >= MAX_CUSTOM_TEMPLATES) {
            return TemplateValidationResult.Invalid(
                "Maximum of $MAX_CUSTOM_TEMPLATES custom templates reached.",
            )
        }

        val resolvedCreatedAt = when {
            isValidIsoInstant(createdAt) -> createdAt!!.trim()
            existingMatch != null && isValidIsoInstant(existingMatch.createdAt) -> existingMatch.createdAt.trim()
            else -> Instant.now().toString()
        }

        return TemplateValidationResult.Valid(
            CustomTemplateEntry(
                id = resolvedId,
                name = cleanName,
                html = sanitizedHtml,
                createdAt = resolvedCreatedAt,
            ),
        )
    }

    /**
     * Defensively filter and normalize a raw `settings.customTemplates` list: drops invalid,
     * empty, or oversized items, deduplicates by ID, sanitizes HTML, and caps at 25.
     */
    fun normalizeCustomTemplates(rawList: List<CustomTemplateEntry>): List<CustomTemplateEntry> {
        if (rawList.isEmpty()) return emptyList()
        val normalized = ArrayList<CustomTemplateEntry>(minOf(rawList.size, MAX_CUSTOM_TEMPLATES))
        val seenIds = HashSet<String>()

        for (item in rawList) {
            if (normalized.size >= MAX_CUSTOM_TEMPLATES) break
            val res = validateCustomTemplate(
                name = item.name,
                html = item.html,
                existingTemplates = normalized,
                id = item.id,
                createdAt = item.createdAt,
            )
            if (res is TemplateValidationResult.Valid && seenIds.add(res.template.id)) {
                normalized.add(res.template)
            }
        }
        return normalized
    }

    /**
     * Create a safe reusable custom template from an existing note, automatically detecting and
     * stripping passwords, card numbers, CVVs, PINs, TOTP secrets, and API keys when
     * [stripDetectedSecrets] is enabled (default `true`).
     */
    fun createCustomTemplateFromNote(
        name: String,
        noteHtml: String,
        existingTemplates: List<CustomTemplateEntry> = emptyList(),
        stripDetectedSecrets: Boolean = true,
        id: String? = null,
    ): TemplateFromNoteResult {
        val report = detectTemplateSecrets(noteHtml)
        val processedHtml = if (stripDetectedSecrets && report.hasSecrets) {
            stripTemplateSecrets(noteHtml)
        } else {
            noteHtml
        }
        val validation = validateCustomTemplate(
            name = name,
            html = processedHtml,
            existingTemplates = existingTemplates,
            id = id,
        )
        return TemplateFromNoteResult(
            validation = validation,
            secretReportBeforeStrip = report,
            strippedSecrets = stripDetectedSecrets && report.hasSecrets,
        )
    }

    /**
     * Instantiate a template's HTML safely with optional HTML-escaped `{{key}}` placeholder
     * substitutions (sanitized via [HtmlCodec.sanitizeHtml]).
     */
    fun instantiateTemplate(
        templateHtml: String,
        replacements: Map<String, String> = emptyMap(),
    ): String {
        var html = HtmlCodec.sanitizeHtml(templateHtml)
        if (replacements.isNotEmpty()) {
            for ((key, value) in replacements) {
                if (key.isBlank()) continue
                val token = "{{${key.trim()}}}"
                if (html.contains(token)) {
                    html = html.replace(token, escapeHtml(value))
                }
            }
        }
        return html
    }

    // ---- Internal Secret Mask & Line Stripping Helpers ----------------------

    private data class SecretMaskSpan(
        val start: Int,
        val end: Int,
        val openTag: String,
        val innerHtml: String,
        val closeTag: String,
        val text: String,
    )

    private data class HtmlSegment(
        val start: Int,
        val end: Int,
        val rawHtml: String,
        val visible: String,
    )

    private fun isTemplatePlaceholder(valStr: String?): Boolean {
        if (valStr == null) return true
        val trimmed = valStr.trim()
        if (trimmed.isEmpty()) return true
        if (Regex("^[•●▪◦·*\\-_.xX#?]+$").matches(trimmed)) return true
        if (Regex("^[0\\s-]+$").matches(trimmed)) return true
        if (Regex("^<[^>]{1,40}>$").matches(trimmed)) return true
        if (Regex("^\\[[^\\]]{1,40}\\]$").matches(trimmed)) return true
        if (Regex("^\\{[^}]{1,40}\\}$").matches(trimmed)) return true
        val lower = trimmed.lowercase()
        if (lower in TEMPLATE_PLACEHOLDER_EXACT) return true
        if (Regex("^your[-_\\s]").containsMatchIn(lower)) return true
        if (Regex("-placeholder$").containsMatchIn(lower) || Regex("^placeholder[-_\\s]").containsMatchIn(lower)) {
            return true
        }
        if (Regex("^(?:xxxx[\\s-]?){2,}$", RegexOption.IGNORE_CASE).matches(trimmed)) return true
        return false
    }

    private fun unwrapPipeMask(valStr: String): String =
        if (valStr.startsWith("||") && valStr.endsWith("||") && valStr.length > 4) {
            valStr.substring(2, valStr.length - 2).trim()
        } else {
            valStr
        }

    private fun splitKeyValue(line: String): Pair<String, String>? {
        val trimmed = line.trim()
        if (trimmed.isEmpty() || SCHEME_LINE_PREFIX_RE.containsMatchIn(trimmed)) return null
        val m = KV_LINE_RE.matchEntire(trimmed) ?: return null
        val label = m.groupValues[1].trim()
        val sep = m.groupValues[2]
        val value = m.groupValues[3].trim()
        if (sep == ":" && value.startsWith("//")) return null
        if (sep == ":" && TIME_KEY_RE.matches(label) && TIME_VAL_RE.containsMatchIn(value)) return null
        if (label.isEmpty() || value.isEmpty()) return null
        return label to value
    }

    private fun parseAttributes(attrStr: String): Map<String, String> {
        val attrs = LinkedHashMap<String, String>()
        if (attrStr.isEmpty()) return attrs
        val re = Regex("([A-Za-z_:][A-Za-z0-9_.:-]*)(?:\\s*=\\s*(?:\"([^\"]*)\"|'([^']*)'|([^\\s\"'=<>`]+)))?")
        for (m in re.findAll(attrStr)) {
            val key = m.groupValues[1].lowercase()
            val rawVal = when {
                m.groups[2] != null -> m.groups[2]!!.value
                m.groups[3] != null -> m.groups[3]!!.value
                m.groups[4] != null -> m.groups[4]!!.value
                else -> ""
            }
            attrs[key] = LineDiff.decodeHtmlEntities(rawVal)
        }
        return attrs
    }

    private fun findSecretMaskSpans(html: String): List<SecretMaskSpan> {
        val spans = ArrayList<SecretMaskSpan>()
        val len = html.length
        var i = 0

        while (i < len) {
            val lt = html.indexOf('<', i)
            if (lt == -1) break
            if (html.startsWith("<!--", lt)) {
                val close = html.indexOf("-->", lt + 4)
                i = if (close == -1) len else close + 3
                continue
            }
            val openMatch = Regex("^<span\\b", RegexOption.IGNORE_CASE).find(html.substring(lt))
            if (openMatch == null) {
                i = lt + 1
                continue
            }
            val tagEnd = SmartNoteParser.findHtmlTagEnd(html, lt + openMatch.value.length)
            if (tagEnd == -1) break
            val attrStr = html.substring(lt + openMatch.value.length, tagEnd)
            val attrs = parseAttributes(attrStr)
            val classes = (attrs["class"] ?: "").trim().split(Regex("\\s+")).filter { it.isNotEmpty() }
            if ("secret-mask" !in classes) {
                i = tagEnd + 1
                continue
            }

            var depth = 1
            var scan = tagEnd + 1
            var closeStart = -1
            var closeEnd = -1
            while (scan < len && depth > 0) {
                val nextLt = html.indexOf('<', scan)
                if (nextLt == -1) break
                if (html.startsWith("<!--", nextLt)) {
                    val cEnd = html.indexOf("-->", nextLt + 4)
                    scan = if (cEnd == -1) len else cEnd + 3
                    continue
                }
                val nextEnd = SmartNoteParser.findHtmlTagEnd(html, nextLt + 1)
                if (nextEnd == -1) break
                val tagSlice = html.substring(nextLt, nextEnd + 1)
                if (Regex("^<span\\b", RegexOption.IGNORE_CASE).containsMatchIn(tagSlice)) {
                    val subAttr = html.substring(nextLt + 5, nextEnd)
                    if (!Regex("/\\s*$").containsMatchIn(subAttr)) depth++
                } else if (Regex("^</span\\s*>$", RegexOption.IGNORE_CASE).matches(tagSlice)) {
                    depth--
                    if (depth == 0) {
                        closeStart = nextLt
                        closeEnd = nextEnd + 1
                        break
                    }
                }
                scan = nextEnd + 1
            }

            if (closeStart == -1) {
                i = tagEnd + 1
                continue
            }

            val innerHtml = html.substring(tagEnd + 1, closeStart)
            spans.add(
                SecretMaskSpan(
                    start = lt,
                    end = closeEnd,
                    openTag = html.substring(lt, tagEnd + 1),
                    innerHtml = innerHtml,
                    closeTag = html.substring(closeStart, closeEnd),
                    text = SmartNoteParser.stripTagsAndDecode(innerHtml).trim(),
                ),
            )
            i = closeEnd
        }
        return spans
    }

    private fun replaceLineSecretsInHtml(html: String): String {
        val segments = ArrayList<HtmlSegment>()
        val len = html.length
        var segStart = 0
        var i = 0

        fun pushSeg(endIdx: Int) {
            if (endIdx <= segStart) return
            val rawHtml = html.substring(segStart, endIdx)
            val visible = SmartNoteParser.stripTagsAndDecode(rawHtml).trim()
            if (visible.isNotEmpty()) {
                segments.add(HtmlSegment(segStart, endIdx, rawHtml, visible))
            }
        }

        while (i < len) {
            val ch = html[i]
            if (ch == '\r' || ch == '\n') {
                pushSeg(i)
                i += if (ch == '\r' && i + 1 < len && html[i + 1] == '\n') 2 else 1
                segStart = i
                continue
            }
            if (ch == '<') {
                if (html.startsWith("<!--", i)) {
                    val close = html.indexOf("-->", i + 4)
                    i = if (close == -1) len else close + 3
                    continue
                }
                val tm = Regex("^<(/?)([A-Za-z][A-Za-z0-9:-]*)").find(html.substring(i))
                if (tm != null) {
                    val tag = tm.groupValues[2].lowercase()
                    val tagEnd = SmartNoteParser.findHtmlTagEnd(html, i + tm.value.length)
                    if (tagEnd != -1 && (tag == "br" || tag in BLOCK_SPLIT_TAGS)) {
                        pushSeg(i)
                        i = tagEnd + 1
                        segStart = i
                        continue
                    }
                    if (tagEnd != -1) {
                        i = tagEnd + 1
                        continue
                    }
                }
            }
            i++
        }
        pushSeg(len)
        if (segments.isEmpty()) return html

        val out = StringBuilder(html.length)
        var cursor = 0
        for (seg in segments) {
            out.append(html, cursor, seg.start)
            var segHtml = seg.rawHtml
            val visible = seg.visible

            val kv = splitKeyValue(visible)
            val totpSpec = SmartNoteParser.parseTotpLine(visible)
            val cardCandidate = SmartNoteParser.detectCardCandidate(visible)

            var replacementPlaceholder: String? = null
            if (totpSpec != null && !isTemplatePlaceholder(totpSpec.raw)) {
                replacementPlaceholder = "your-2fa-secret"
            } else if (kv != null) {
                val valStr = unwrapPipeMask(kv.second)
                if (!isTemplatePlaceholder(valStr) &&
                    !Regex("^(?:https?|ftp|mailto|tel|upi):", RegexOption.IGNORE_CASE).containsMatchIn(valStr)
                ) {
                    replacementPlaceholder = when {
                        TEMPLATE_TOTP_LABEL_RE.containsMatchIn(kv.first) -> "your-2fa-secret"
                        TEMPLATE_CARD_LABEL_RE.containsMatchIn(kv.first) &&
                            !TEMPLATE_PAN_EXCLUDE_RE.containsMatchIn(kv.first) &&
                            valStr.count { it.isDigit() } >= 13 -> "0000 0000 0000 0000"
                        TEMPLATE_CVV_LABEL_RE.containsMatchIn(kv.first) &&
                            Regex("\\d{3,4}").containsMatchIn(valStr) -> "000"
                        TEMPLATE_SECRET_LABEL_RE.containsMatchIn(kv.first) &&
                            !TEMPLATE_SECRET_EXCLUDED_LABEL_RE.containsMatchIn(kv.first) -> "••••••••••••"
                        else -> null
                    }
                }
            }

            if (replacementPlaceholder != null && kv != null) {
                segHtml = replaceSegmentKvValue(segHtml, replacementPlaceholder)
            } else {
                var guard = 0
                var cand = cardCandidate
                while (cand != null && cand.luhnValid && !isTemplatePlaceholder(cand.rawDigits) && guard < 10) {
                    val nextHtml = segHtml.replace(cand.matchedRaw, "0000 0000 0000 0000")
                    if (nextHtml == segHtml) break
                    segHtml = nextHtml
                    cand = SmartNoteParser.detectCardCandidate(SmartNoteParser.stripTagsAndDecode(segHtml).trim())
                    guard++
                }
            }

            out.append(segHtml)
            cursor = seg.end
        }
        out.append(html, cursor, html.length)
        return out.toString()
    }

    private fun replaceSegmentKvValue(rawHtml: String, placeholder: String): String {
        val len = rawHtml.length
        val openStack = ArrayList<String>()
        var i = 0
        var sepEnd = -1

        while (i < len) {
            if (rawHtml[i] == '<') {
                if (rawHtml.startsWith("<!--", i)) {
                    val close = rawHtml.indexOf("-->", i + 4)
                    i = if (close == -1) len else close + 3
                    continue
                }
                val tm = Regex("^<(/?)([A-Za-z][A-Za-z0-9:-]*)").find(rawHtml.substring(i))
                val te = SmartNoteParser.findHtmlTagEnd(rawHtml, i + 1)
                if (tm != null && te != -1) {
                    val isClose = tm.groupValues[1] == "/"
                    val tag = tm.groupValues[2].lowercase()
                    val attrStr = rawHtml.substring(i + tm.value.length, te)
                    val selfClosing = Regex("/\\s*$").containsMatchIn(attrStr) || tag in VOID_TAGS
                    if (!isClose && !selfClosing) {
                        openStack.add(tag)
                    } else if (isClose) {
                        for (k in openStack.lastIndex downTo 0) {
                            if (openStack[k] == tag) {
                                while (openStack.size > k) openStack.removeAt(openStack.lastIndex)
                                break
                            }
                        }
                    }
                    i = te + 1
                    continue
                }
            }
            if (rawHtml[i] == ':' || rawHtml[i] == '=') {
                sepEnd = i + 1
                break
            }
            i++
        }

        if (sepEnd == -1) return rawHtml

        var pos = sepEnd
        while (pos < len && openStack.isNotEmpty()) {
            val cm = Regex("^</([A-Za-z][A-Za-z0-9:-]*)\\s*>").find(rawHtml.substring(pos)) ?: break
            val closeName = cm.groupValues[1].lowercase()
            if (openStack.last() != closeName) break
            openStack.removeAt(openStack.lastIndex)
            pos += cm.value.length
        }
        while (pos < len) {
            if (rawHtml[pos] == ' ' || rawHtml[pos] == '\t') {
                pos++
                continue
            }
            val nbsp = Regex("^(?:&nbsp;|&#160;|&#x0*a0;)", RegexOption.IGNORE_CASE).find(rawHtml.substring(pos))
            if (nbsp != null) {
                pos += nbsp.value.length
                continue
            }
            break
        }

        var endPos = len
        while (openStack.isNotEmpty() && endPos > pos) {
            val expected = openStack.last()
            val tail = rawHtml.substring(pos, endPos)
            val re = Regex("</${Regex.escape(expected)}\\s*>\\s*$", RegexOption.IGNORE_CASE)
            val m = re.find(tail) ?: break
            endPos -= m.value.length
            openStack.removeAt(openStack.lastIndex)
        }

        val prefix = rawHtml.substring(0, pos)
        val suffix = rawHtml.substring(endPos)
        val hasSpace = Regex("[ \\t]$").containsMatchIn(prefix) ||
            Regex("(?:&nbsp;|&#160;|&#x0*a0;)$", RegexOption.IGNORE_CASE).containsMatchIn(prefix)
        return prefix + (if (hasSpace) "" else " ") + placeholder + suffix
    }

    private fun generateCustomTemplateId(random: SecureRandom): String {
        val bytes = ByteArray(6)
        random.nextBytes(bytes)
        val hex = CharArray(12)
        for (i in bytes.indices) {
            val v = bytes[i].toInt() and 0xFF
            hex[i * 2] = HEX_LOWER[v ushr 4]
            hex[i * 2 + 1] = HEX_LOWER[v and 0x0F]
        }
        return "tpl_${System.currentTimeMillis()}_${String(hex)}"
    }

    private fun isValidIsoInstant(raw: String?): Boolean {
        val trimmed = raw?.trim().orEmpty()
        if (trimmed.isEmpty()) return false
        return runCatching { Instant.parse(trimmed) }.isSuccess
    }

    private fun escapeHtml(str: String): String =
        str.replace("&", "&amp;")
            .replace("<", "&lt;")
            .replace(">", "&gt;")
            .replace("\"", "&quot;")
            .replace("'", "&#39;")
}
