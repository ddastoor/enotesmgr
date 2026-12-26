package com.ddastoor.enotesmgr.core.templates

data class NoteTemplate(
    val id: String,
    val name: String,
    val description: String,
    val html: String,
)

/**
 * Built-in structured note templates matching `www/js/lib/templates.js` verbatim.
 */
object NoteTemplates {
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

    fun byId(id: String): NoteTemplate? = ALL.firstOrNull { it.id == id }
}
