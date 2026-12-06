// "See password" checkbox for every form that has password fields.
document.querySelectorAll('form').forEach(function (form, n) {
  var fields = form.querySelectorAll('input[type="password"]');
  if (!fields.length) return;
  var wrap = document.createElement('div');
  wrap.className = 'show-pw';
  var box = document.createElement('input');
  box.type = 'checkbox';
  box.id = 'show-pw-' + n;
  var label = document.createElement('label');
  label.htmlFor = box.id;
  label.textContent = 'See password';
  wrap.appendChild(box);
  wrap.appendChild(label);
  fields[fields.length - 1].insertAdjacentElement('afterend', wrap);
  box.addEventListener('change', function () {
    fields.forEach(function (f) { f.type = box.checked ? 'text' : 'password'; });
  });
});

// Ask for confirmation before submitting forms marked with data-confirm.
document.querySelectorAll('form[data-confirm]').forEach(function (f) {
  f.addEventListener('submit', function (e) {
    if (!window.confirm(f.getAttribute('data-confirm'))) e.preventDefault();
  });
});
