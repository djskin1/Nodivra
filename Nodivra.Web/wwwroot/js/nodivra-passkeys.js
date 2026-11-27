
function showMessage(element, message, success = false) {
    if (!element) return;

    element.textContent = message;
    element.className = success
        ? "alert alert-success mt-3"
        : "alert alert-danger mt-3";
}

function getAntiforgeryToken(element) {
    const root = element.closest(
        "[data-passkey-area]"
    );

    const input = root?.querySelector(
        'input[name="__RequestVerificationToken"]'
    );

    if (!input?.value) {
        throw new Error(
            "Beveiligingstoken ontbreekt. Vernieuw de pagina."
        );
    }

    return input.value;
}

async function postJson(url, body, token) {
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
        const message = await response.text();

        throw new Error(
            message || "De aanvraag is mislukt."
        );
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
        { credentials: "same-origin" }
    );

    if (!response.ok) {
        throw new Error(
            "Passkeys konden niet worden opgehaald."
        );
    }

    const keys = await response.json();

    list.replaceChildren();

    if (keys.length === 0) {
        const empty = document.createElement("p");
        empty.textContent = "Nog geen passkeys geregistreerd.";
        empty.className = "nd-muted";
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
        remove.className = "btn btn-outline-danger btn-sm";
        remove.textContent = "Verwijderen";
        remove.dataset.passkeyRemove = key.id;

        row.append(name, remove);
        list.appendChild(row);
    }
}

async function registerPasskey(button) {
    const area = button.closest("[data-passkey-area]");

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
        showMessage(
            status,
            "Vul de naam en je huidige wachtwoord in."
        );
        return;
    }

    const token = getAntiforgeryToken(button);

    const options = await postJson(
        "/security/passkeys/register/begin",
        { currentPassword: password, name },
        token
    );

    const publicKey =
        PublicKeyCredential
            .parseCreationOptionsFromJSON(options);

    const credential = await navigator.credentials.create({
        publicKey
    });

    if (!credential) {
        throw new Error(
            "De passkeyregistratie is geannuleerd."
        );
    }

    await postJson(
        "/security/passkeys/register/finish",
        credential.toJSON(),
        token
    );

    showMessage(
        status,
        "De passkey is succesvol geregistreerd.",
        true
    );

    await refreshPasskeys(area);
}

async function loginWithPasskey(button) {
    const area = button.closest("[data-passkey-area]");

    const status = area.querySelector(
        "[data-passkey-status]"
    );

    const username = area.querySelector(
        "[data-passkey-username]"
    )?.value?.trim() ?? "";

    if (!username) {
        showMessage(
            status,
            "Vul eerst je gebruikersnaam in."
        );
        return;
    }

    const token = getAntiforgeryToken(button);

    const options = await postJson(
        "/security/passkeys/login/begin",
        { userName: username },
        token
    );

    const publicKey =
        PublicKeyCredential
            .parseRequestOptionsFromJSON(options);

    const credential = await navigator.credentials.get({
        publicKey
    });

    if (!credential) {
        throw new Error(
            "Passkeyaanmelding is geannuleerd."
        );
    }

    await postJson(
        "/security/passkeys/login/finish",
        credential.toJSON(),
        token
    );

    window.location.assign("/");
}

async function removePasskey(button) {
    const area = button.closest("[data-passkey-area]");

    const status = area.querySelector(
        "[data-passkey-status]"
    );

    const password = area.querySelector(
        "[data-passkey-password]"
    )?.value ?? "";

    if (!password) {
        showMessage(
            status,
            "Vul eerst je huidige wachtwoord in."
        );
        return;
    }

    if (!window.confirm(
        "Weet je zeker dat je deze passkey wilt verwijderen?"
    )) {
        return;
    }

    await postJson(
        "/security/passkeys/remove",
        {
            id: button.dataset.passkeyRemove,
            currentPassword: password
        },
        getAntiforgeryToken(button)
    );

    showMessage(
        status,
        "De passkey is verwijderd.",
        true
    );

    await refreshPasskeys(area);
}

document.addEventListener("click", async event => {
    const button = event.target.closest(
        "[data-passkey-register], " +
        "[data-passkey-login], " +
        "[data-passkey-remove]"
    );

    if (!button || button.disabled) return;

    event.preventDefault();

    const area = button.closest("[data-passkey-area]");
    const status = area?.querySelector(
        "[data-passkey-status]"
    );

    button.disabled = true;

    try {
        if (!window.PublicKeyCredential ||
            !window.isSecureContext) {
            throw new Error(
                "Passkeys vereisen een vertrouwde HTTPS-verbinding."
            );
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
        showMessage(
            status,
            error?.message ||
            "De passkeybewerking is mislukt."
        );
    }
    finally {
        button.disabled = false;
    }
});

document.addEventListener(
    "DOMContentLoaded",
    async () => {
        for (const area of document.querySelectorAll(
            "[data-passkey-area='manage']"
        )) {
            try {
                await refreshPasskeys(area);
            }
            catch {
                // The user can retry after refreshing.
            }
        }
    }
);
