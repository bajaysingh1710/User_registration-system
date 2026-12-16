document.addEventListener("DOMContentLoaded", () => {
    // Password visibility toggles
    document.querySelectorAll(".toggle-password").forEach((button) => {
        button.addEventListener("click", () => {
            const targetId = button.getAttribute("data-target");
            const input = document.getElementById(targetId);
            if (!input) {
                return;
            }
            const isHidden = input.type === "password";
            input.type = isHidden ? "text" : "password";
            button.textContent = isHidden ? "Hide" : "Show";
        });
    });

    // Basic client-side usability feedback and submit loading state
    const registerForm = document.getElementById("register-form");
    if (registerForm) {
        registerForm.addEventListener("submit", () => {
            const submitBtn = document.getElementById("register-submit");
            if (submitBtn) {
                submitBtn.disabled = true;
                submitBtn.textContent = "CREATING ACCOUNT...";
            }
        });
    }
});
