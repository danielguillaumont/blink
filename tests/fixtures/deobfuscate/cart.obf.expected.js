function _v1() {
  var _v2 = ['10PppzkS', '200OuOmfj', ' EUR', '17826974MfVZfa', 'Cake', '14eeZUOr', 'getElementById', '2277633Fqjtbv', ', total: ', 'textContent', '29985VYfkbD', 'length', 'reduce', '186632fLvMSB', '416928suVvmj', '8382UbERaS', 'price', 'Tea', '694709jDrEXO', 'cart-summary', 'Items: ', '315uRdFoe'];
  _v1 = function() {
    return _v2;
  };
  return _v1();
}
var _v3 = _v4;
(function(_v5, _v6) {
  var _v7 = _v4,
    _v8 = _v5();
  while (!![]) {
    try {
      var _v9 = parseInt("694709jDrEXO") / 1 + parseInt("416928suVvmj") / 2 + parseInt("2277633Fqjtbv") / 3 + -parseInt("200OuOmfj") / 4 * (parseInt("29985VYfkbD") / 5) + parseInt("8382UbERaS") / 6 * (-parseInt("14eeZUOr") / 7) + -parseInt("186632fLvMSB") / 8 * (-parseInt("315uRdFoe") / 9) + -parseInt("10PppzkS") / 10 * (parseInt("17826974MfVZfa") / 11);
      if (_v9 === _v6) break;
      else _v8.push(_v8.shift());
    } catch (_v10) {
      _v8.push(_v8.shift());
    }
  }
}(_v1, 555621));
var items = [{
  'label': "Tea",
  'price': 4
}, {
  'label': "Cake",
  'price': 6
}];

function total(_v11) {
  var _v12 = _v3;
  return _v11.reduce(function(_v13, _v14) {
    var _v15 = _v12;
    return _v13 + _v14.price;
  }, 0);
}

function _v4(_v16, _v17) {
  var _v18 = _v1();
  return _v4 = function(_v19, _v20) {
    _v19 = _v19 - 319;
    var _v21 = _v18[_v19];
    return _v21;
  }, _v4(_v16, _v17);
}
var summary = document.getElementById("cart-summary");
summary && (summary.textContent = "Items: " + items.length + ", total: " + total(items) + " EUR");
