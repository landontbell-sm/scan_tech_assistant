() => {
  // The plugin details panel beside the chat. Drag the handle between them to resize it, or
  // past its minimum to close it; the header button opens and closes it. Its width and
  // whether it's open are kept in this browser.
  const MIN = 280;
  const info = document.querySelector("#info");
  const handle = document.querySelector("#info-handle");
  const toggle = document.querySelector("#info-toggle");
  if (!info || !handle || !toggle) return;
  const main = info.parentElement;

  const setWidth = (px) => main.style.setProperty("--info-width", `${px}px`);
  const setOpen = (open) => {
    main.classList.toggle("info-closed", !open);
    toggle.setAttribute("aria-expanded", open);
    localStorage.setItem("info-open", open);
  };

  setWidth(Number(localStorage.getItem("info-width")) || 380);
  setOpen(localStorage.getItem("info-open") !== "false");
  toggle.addEventListener("click", () => setOpen(main.classList.contains("info-closed")));

  handle.addEventListener("pointerdown", (down) => {
    down.preventDefault();
    handle.setPointerCapture(down.pointerId);
    document.body.classList.add("resizing");
    const right = info.getBoundingClientRect().right;
    let wanted = 0;
    const move = (e) => {
      wanted = right - e.clientX;
      setWidth(Math.round(Math.min(Math.max(wanted, MIN), window.innerWidth * 0.7)));
    };
    handle.addEventListener("pointermove", move);
    handle.addEventListener(
      "pointerup",
      () => {
        handle.removeEventListener("pointermove", move);
        document.body.classList.remove("resizing");
        if (wanted && wanted < MIN / 2) setOpen(false);
        else localStorage.setItem("info-width", parseInt(main.style.getPropertyValue("--info-width"), 10));
      },
      { once: true },
    );
  });
}
