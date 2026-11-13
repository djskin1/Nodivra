
const storageKey = "nodivra.theme";

export function getTheme() {
    try {
        const theme = localStorage.getItem(storageKey);

        if (theme === "dark") return true;
        if (theme === "light") return false;

        return window.matchMedia(
            "(prefers-color-scheme: dark)"
        ).matches;
    } catch {
        return false;
    }
}

export function setTheme(theme) {
    try {
        localStorage.setItem(storageKey, theme);
    } catch {
        // Opslag niet beschikbaar.
    }
}
