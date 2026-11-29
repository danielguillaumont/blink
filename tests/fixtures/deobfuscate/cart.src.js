// Benign source for the deobfuscation golden tests.
var items = [{ label: "Tea", price: 4 }, { label: "Cake", price: 6 }];
function total(list) {
  return list.reduce(function (sum, item) { return sum + item.price; }, 0);
}
var summary = document.getElementById("cart-summary");
if (summary) {
  summary.textContent = "Items: " + items.length + ", total: " + total(items) + " EUR";
}
