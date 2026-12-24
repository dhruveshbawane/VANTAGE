// Applies the saved theme and sidebar width before first paint so the page does not flash. Without a saved choice the sidebar starts collapsed on small laptops and tablets.
try {
  var t = localStorage.getItem('vantage-theme');
  if (t === 'light' || t === 'dark' || t === 'console') document.documentElement.dataset.theme = t;
  var s = localStorage.getItem('vantage-sidebar');
  if (s === 'compact' || (!s && window.innerWidth < 1200)) document.documentElement.dataset.sidebar = 'compact';
} catch (e) { /* storage unavailable: keep the defaults */ }
