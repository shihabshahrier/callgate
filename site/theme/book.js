// A "Copy" button on each code block. It reads only the block's own text and
// writes it to the clipboard; it fetches nothing.
"use strict";

for (const block of document.querySelectorAll("main pre > code")) {
  const button = document.createElement("button");
  button.type = "button";
  button.className = "copy";
  button.textContent = "Copy";
  button.addEventListener("click", () => {
    navigator.clipboard.writeText(block.innerText).then(
      () => {
        button.textContent = "Copied";
      },
      () => {
        button.textContent = "Select and copy";
      },
    );
  });
  block.parentElement.prepend(button);
}
