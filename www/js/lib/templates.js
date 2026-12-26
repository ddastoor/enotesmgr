// Built-in structured note templates + template picker modal.
// Pure ESM; NOTE_TEMPLATES has zero DOM dependencies so it can be tested in Node.

import { buildModal } from "./dialogs.js";

export const NOTE_TEMPLATES = Object.freeze([
    Object.freeze({
        id: "login",
        name: "Login / Account",
        description: "Website, username, masked password, 2FA / recovery, and notes",
        html: [
            "<h3>Login / Account</h3>",
            "<div><strong>Website:</strong> https://</div>",
            "<div><strong>Username:</strong> </div>",
            "<div><strong>Password:</strong> <span class=\"secret-mask\">••••••••••••</span></div>",
            "<div><strong>2FA / Recovery:</strong> <span class=\"secret-mask\">backup-code</span></div>",
            "<div><strong>Notes:</strong> </div>",
        ].join("\n"),
    }),
    Object.freeze({
        id: "bank",
        name: "Bank / Credit Card",
        description: "Institution, masked account or card number, expiry, CVV / PIN, support",
        html: [
            "<h3>Bank / Credit Card</h3>",
            "<div><strong>Institution:</strong> </div>",
            "<div><strong>Account / Card #:</strong> <span class=\"secret-mask\">0000 0000 0000 0000</span></div>",
            "<div><strong>Expiry:</strong> MM/YY</div>",
            "<div><strong>CVV / PIN:</strong> <span class=\"secret-mask\">000</span></div>",
            "<div><strong>Support Phone:</strong> </div>",
            "<div><strong>Notes:</strong> </div>",
        ].join("\n"),
    }),
    Object.freeze({
        id: "server",
        name: "Server / API Key",
        description: "Host / endpoint, username, masked monospace API key / token, and notes",
        html: [
            "<h3>Server / API Key</h3>",
            "<div><strong>Host / Endpoint:</strong> <code class=\"mono-inline\">https://api.example.com</code></div>",
            "<div><strong>Username:</strong> <code class=\"mono-inline\">admin</code></div>",
            "<div><strong>API Key / Token:</strong> <span class=\"secret-mask\"><code class=\"mono-inline\">token-placeholder</code></span></div>",
            "<div><strong>Notes:</strong> </div>",
        ].join("\n"),
    }),
    Object.freeze({
        id: "identity",
        name: "ID / Passport",
        description: "Document type, masked number, issued and expiry dates, and notes",
        html: [
            "<h3>ID / Passport</h3>",
            "<div><strong>Document Type:</strong> Passport</div>",
            "<div><strong>Number:</strong> <span class=\"secret-mask\">A00000000</span></div>",
            "<div><strong>Issued:</strong> YYYY-MM-DD</div>",
            "<div><strong>Expires:</strong> YYYY-MM-DD</div>",
            "<div><strong>Notes:</strong> </div>",
        ].join("\n"),
    }),
    Object.freeze({
        id: "recovery",
        name: "Recovery Kit",
        description: "Service, account, and interactive backup code checklist",
        html: [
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
        ].join("\n"),
    }),
]);

// Opens a modal listing all built-in templates as clickable buttons plus Cancel.
// Resolves with the chosen template's HTML string, or null if cancelled/escaped.
export function showTemplatePickerModal() {
    let selectedHtml = null;

    const body = document.createElement("div");
    body.className = "template-picker-body";

    const hint = document.createElement("div");
    hint.className = "modal-text template-picker-hint";
    hint.textContent = "Choose a template to insert into the note:";
    body.appendChild(hint);

    const list = document.createElement("div");
    list.className = "template-options";
    body.appendChild(list);

    const modalPromise = buildModal({
        title: "Insert Template",
        body,
        buttons: [
            {
                label: "Cancel",
                value: null,
                variant: "btn-tonal",
                isCancel: true,
                onClick: () => selectedHtml,
            },
        ],
    });

    const card = body.closest(".modal-card");
    const cancelBtn = card && card.querySelector(".modal-actions .btn");
    if (card) card.classList.add("template-picker-modal");

    NOTE_TEMPLATES.forEach((tpl) => {
        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = "template-option-btn";
        btn.dataset.templateId = tpl.id;

        const nameEl = document.createElement("span");
        nameEl.className = "template-option-name";
        nameEl.textContent = tpl.name;

        const descEl = document.createElement("span");
        descEl.className = "template-option-desc";
        descEl.textContent = tpl.description;

        btn.append(nameEl, descEl);
        btn.addEventListener("click", () => {
            selectedHtml = tpl.html;
            if (cancelBtn) cancelBtn.click();
        });
        list.appendChild(btn);
    });

    return modalPromise;
}
