// Auto-refresh the page every 15 seconds, but pause when the tab is hidden
// so we don't burn cycles on a background tab.
(function () {
    const REFRESH_MS = 15_000;
    let timer = null;

    function schedule() {
        clearTimeout(timer);
        if (document.hidden) return;
        timer = setTimeout(() => {
            window.location.reload();
        }, REFRESH_MS);
    }

    document.addEventListener("visibilitychange", schedule);
    schedule();
})();
