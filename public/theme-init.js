(function () {
  try {
    var saved = localStorage.getItem('myti_theme_v2');
    if (saved === 'light') {
      document.documentElement.classList.remove('dark');
    } else {
      document.documentElement.classList.add('dark');
    }
  } catch (e) {}
})();
