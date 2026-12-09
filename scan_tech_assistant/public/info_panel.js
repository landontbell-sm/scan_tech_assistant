// js_on_load of the drag handle between the chat and the plugin details panel. Drag it to
// resize the panel, or past its minimum to close it; its tab and the header button open and
// close it. The panel's width and whether it's open are kept in this browser.
const MIN = 280;
const handle = element.closest("#info-handle");
const tab = element.querySelector(".info-tab");
const toggle = document.querySelector("#info-toggle");
const info = document.querySelector("#info");
const main = info.parentElement;

const setWidth = (px) => main.style.setProperty("--info-width", `${px}px`);
const setOpen = (open) => {
  main.classList.toggle("info-closed", !open);
  toggle.setAttribute("aria-expanded", open);
  tab.setAttribute("aria-label", open ? "Hide plugin details" : "Show plugin details");
  localStorage.setItem("info-open", open);
};
const isOpen = () => !main.classList.contains("info-closed");

setWidth(Number(localStorage.getItem("info-width")) || 380);
setOpen(localStorage.getItem("info-open") !== "false");
for (const button of [toggle, tab]) button.addEventListener("click", () => setOpen(!isOpen()));

handle.addEventListener("pointerdown", (down) => {
  if (!isOpen() || down.target === tab) return;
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
