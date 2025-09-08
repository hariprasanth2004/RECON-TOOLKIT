document.addEventListener("DOMContentLoaded", function () {
    console.log("✅ app.js loaded");

    const runBtn = document.getElementById("runScanBtn");
    const targetInput = document.getElementById("targetInput");
    const scanResult = document.getElementById("scanResult");

    if (runBtn) {
        runBtn.addEventListener("click", async function () {
            const target = targetInput.value.trim();
            if (!target) {
                alert("⚠️ Please enter a target domain!");
                return;
            }

            scanResult.innerHTML = "⏳ Running scan...";

            try {
                const response = await fetch("/run_scan", {
                    method: "POST",
                    headers: {
                        "Content-Type": "application/json"
                    },
                    body: JSON.stringify({ target: target })
                });

                const data = await response.json();
                scanResult.innerHTML = "✅ " + data.message;
            } catch (err) {
                console.error(err);
                scanResult.innerHTML = "❌ Error running scan";
            }
        });
    }
});
