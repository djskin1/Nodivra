
const keys = Object.freeze({
    theme: "nodivra.theme",
    language: "nodivra.language"
});

export function getTheme() {
    try {
        const saved = localStorage.getItem(keys.theme);

        if (saved === "dark" || saved === "light")
            return saved;
    } catch {
        // Browseropslag mogelijk geblokkeerd.
    }

    return window.matchMedia(
        "(prefers-color-scheme: dark)"
    ).matches ? "dark" : "light";
}

export function setTheme(theme) {
    if (theme !== "dark" && theme !== "light")
        return;

    try {
        localStorage.setItem(keys.theme, theme);
    } catch {
    }
}

export function getLanguage() {
    try {
        const saved = localStorage.getItem(keys.language);

        if (saved === "nl-NL" || saved === "en-US")
            return saved;
    } catch {
    }

    return "nl-NL";
}

export function setLanguage(language) {
    if (language !== "nl-NL" && language !== "en-US")
        return;

    try {
        localStorage.setItem(keys.language, language);
    } catch {
    }
}
