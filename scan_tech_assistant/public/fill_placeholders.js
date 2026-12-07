() => {
  // Swaps <TARGET> and <PORT> in the chat's code blocks for what the tech typed in the
  // sidebar. It runs only in the browser: the boxes aren't inputs to any server event, so
  // targets never reach the server, Claude, or the saved chat history.
  const value = (id) => document.querySelector(`#${id} :is(input, textarea)`)?.value.trim();

  const fill = () => {
    const values = { "<TARGET>": value("target"), "<PORT>": value("port") };
    for (const code of document.querySelectorAll("#chat pre code")) {
      // New or re-rendered text from the server becomes the template to fill in
      if (code.textContent !== code.dataset.shown) code.dataset.raw = code.textContent;
      let text = code.dataset.raw;
      for (const [placeholder, v] of Object.entries(values)) {
        if (v) text = text.replaceAll(placeholder, v);
      }
      code.dataset.shown = text;
      if (code.textContent !== text) code.textContent = text;
    }
  };

  new MutationObserver(fill).observe(document.body, {
    childList: true,
    subtree: true,
    characterData: true,
  });
  document.addEventListener("input", fill);
}
