
function passkeyMessage(area, name) {
    if (!area) return "";

    const attribute =
        "data-message-" +
        name.replace(/[A-Z]/g, letter =>
            "-" + letter.toLowerCase()
        );

    return area.getAttribute(attribute) ?? "";
}

function showPasskeyMessage(
    element,
    message,
    success = false
) {
    if (!element) return;

    element.textContent = message;

    element.className = success
        ? "alert alert-success mt-3"
        : "alert alert-danger mt-3";
}

function getPasskeyToken(element) {
    const area = element.closest(
        "[data-passkey-area]"
    );

    const input = area?.querySelector(
        'input[name="__RequestVerificationToken"]'
    );

    if (!input?.value) {
        throw new Error("expired");
    }

    return input.value;
}

async function passkeyPost(url, body, token) {
    const response = await fetch(url, {
        method: "POST",
        credentials: "same-origin",
        headers: {
            "Content-Type": "application/json",
            "RequestVerificationToken": token
        },
        body: JSON.stringify(body)
    });

    if (!response.ok) {
        if (response.status === 401 ||
            response.status === 403) {
            throw new Error("failed");
        }

        if (response.status === 400 ||
            response.status === 409) {
            throw new Error("failed");
        }

        throw new Error("failed");
    }

    return await response.json();
}

async function refreshPasskeys(area) {
    const list = area.querySelector(
        "[data-passkey-list]"
    );

    if (!list) return;

    const response = await fetch(
        "/security/passkeys",
        {
            method: "GET",
            credentials: "same-origin"
        }
    );

    if (!response.ok) {
        throw new Error("load");
    }

    const keys = await response.json();

    list.replaceChildren();

    if (keys.length === 0) {
        const empty = document.createElement("p");

        empty.className = "nd-muted";

        empty.textContent =
            passkeyMessage(area, "empty");

        list.appendChild(empty);
        return;
    }

    for (const key of keys) {
        const row = document.createElement("div");

        row.className =
            "d-flex flex-wrap align-items-center " +
            "justify-content-between gap-2 py-2";

        const name = document.createElement("span");

        name.textContent = key.name;

        const remove = document.createElement("button");

        remove.type = "button";

        remove.className =
            "btn btn-outline-danger btn-sm";

        remove.textContent =
            passkeyMessage(area, "remove");

        remove.dataset.passkeyRemove = key.id;

        row.append(name, remove);

        list.appendChild(row);
    }
}

async function registerPasskey(button) {
    const area = button.closest(
        "[data-passkey-area]"
    );

    const status = area.querySelector(
        "[data-passkey-status]"
    );

    const password = area.querySelector(
        "[data-passkey-password]"
    )?.value ?? "";

    const name = area.querySelector(
        "[data-passkey-name]"
    )?.value?.trim() ?? "";

    if (!password || !name) {
        throw new Error("required");
    }

    const token = getPasskeyToken(button);

    const options = await passkeyPost(
        "/security/passkeys/register/begin",
        {
            currentPassword: password,
            name
        },
        token
    );

    const publicKey =
        PublicKeyCredential
            .parseCreationOptionsFromJSON(options);

    const credential =
        await navigator.credentials.create({
            publicKey
        });

    if (!credential) {
        throw new Error("cancelled");
    }

    await passkeyPost(
        "/security/passkeys/register/finish",
        credential.toJSON(),
        token
    );

    showPasskeyMessage(
        status,
        passkeyMessage(area, "addSuccess"),
        true
    );

    await refreshPasskeys(area);
}

async function loginWithPasskey(button) {
    const area = button.closest(
        "[data-passkey-area]"
    );

    const username = area.querySelector(
        "[data-passkey-username]"
    )?.value?.trim() ?? "";

    if (!username) {
        throw new Error("required");
    }

    const token = getPasskeyToken(button);

    const options = await passkeyPost(
        "/security/passkeys/login/begin",
        {
            userName: username
        },
        token
    );

    const publicKey =
        PublicKeyCredential
            .parseRequestOptionsFromJSON(options);

    const credential =
        await navigator.credentials.get({
            publicKey
        });

    if (!credential) {
        throw new Error("cancelled");
    }

    await passkeyPost(
        "/security/passkeys/login/finish",
        credential.toJSON(),
        token
    );

    window.location.assign("/");
}

async function removePasskey(button) {
    const area = button.closest(
        "[data-passkey-area]"
    );

    const password = area.querySelector(
        "[data-passkey-password]"
    )?.value ?? "";

    if (!password) {
        throw new Error("required");
    }

    const confirmed = window.confirm(
        passkeyMessage(area, "removeConfirm")
    );

    if (!confirmed) {
        return;
    }

    const token = getPasskeyToken(button);

    await passkeyPost(
        "/security/passkeys/remove",
        {
            id: button.dataset.passkeyRemove,
            currentPassword: password
        },
        token
    );

    const status = area.querySelector(
        "[data-passkey-status]"
    );

    showPasskeyMessage(
        status,
        passkeyMessage(area, "removeSuccess"),
        true
    );

    await refreshPasskeys(area);
}

document.addEventListener(
    "click",
    async event => {
        const button = event.target.closest(
            "[data-passkey-register], " +
            "[data-passkey-login], " +
            "[data-passkey-remove]"
        );

        if (!button || button.disabled) {
            return;
        }

        event.preventDefault();

        const area = button.closest(
            "[data-passkey-area]"
        );

        const status = area?.querySelector(
            "[data-passkey-status]"
        );

        button.disabled = true;

        try {
            if (!window.PublicKeyCredential ||
                !window.isSecureContext) {
                throw new Error("https");
            }

            if (button.hasAttribute(
                "data-passkey-register")) {
                await registerPasskey(button);
            }
            else if (button.hasAttribute(
                "data-passkey-login")) {
                await loginWithPasskey(button);
            }
            else if (button.hasAttribute(
                "data-passkey-remove")) {
                await removePasskey(button);
            }
        }
        catch (error) {
            let key = error?.message ?? "failed";

            if (error?.name === "NotAllowedError" ||
                error?.name === "AbortError") {
                key = "cancelled";
            }

            const supported = [
                "required",
                "cancelled",
                "failed",
                "load",
                "expired",
                "https"
            ];

            if (!supported.includes(key)) {
                key = "failed";
            }

            const message =
                passkeyMessage(area, key) ||
                passkeyMessage(area, "failed");

            showPasskeyMessage(status, message);
        }
        finally {
            button.disabled = false;
        }
    }
);

// ==============================================
// BLAZOR NAVIGATION
// ==============================================

async function initializePasskeyLists() {
    const areas = document.querySelectorAll(
        '[data-passkey-area="manage"]:not(' +
        '[data-passkey-initialized])'
    );

    for (const area of areas) {
        area.dataset.passkeyInitialized = "true";

        try {
            await refreshPasskeys(area);
        }
        catch {
            const list = area.querySelector(
                "[data-passkey-list]"
            );

            if (list) {
                list.textContent =
                    passkeyMessage(area, "load");
            }
        }
    }
}

const passkeyObserver = new MutationObserver(() => {
    void initializePasskeyLists();
});

function startPasskeyObserver() {
    if (!document.body) return;

    passkeyObserver.observe(document.body, {
        childList: true,
        subtree: true
    });

    void initializePasskeyLists();
}

if (document.readyState === "loading") {
    document.addEventListener(
        "DOMContentLoaded",
        startPasskeyObserver,
        { once: true }
    );
}
else {
    startPasskeyObserver();
}
