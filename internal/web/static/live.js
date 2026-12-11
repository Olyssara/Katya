// Live dashboard updates. htmx is loaded first (defer preserves order); its
// eval-based features are disabled to stay compatible with a strict CSP.
if (window.htmx) {
	htmx.config.allowEval = false;
}

// The theme switches variants with a `.dark` class.
if (window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches) {
	document.documentElement.classList.add("dark");
}

document.querySelectorAll("[data-live-topic]").forEach(function (el) {
	var source = new EventSource("/events?topic=" + encodeURIComponent(el.getAttribute("data-live-topic")));
	source.addEventListener("update", function (ev) {
		if (el.hasAttribute("data-live-append")) {
			// Terminal output: structured chunks are appended, other events
			// become plain lines.
			var text = ev.data;
			try {
				var msg = JSON.parse(ev.data);
				if (msg && typeof msg.chunk === "string") {
					text = msg.chunk;
				}
			} catch (ignore) {
				text = ev.data + "\n";
			}
			el.textContent += text;
			el.scrollTop = el.scrollHeight;
			return;
		}
		var target = document.getElementById("plan-list");
		if (target && window.htmx) {
			htmx.ajax("GET", "/fragments/plans", { target: target, swap: "innerHTML" });
			return;
		}
		location.reload();
	});
});
