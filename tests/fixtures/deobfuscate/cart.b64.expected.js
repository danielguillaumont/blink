function _v1(_v2, _v3) {
  var _v4 = _v5();
  return _v1 = function(_v6, _v7) {
    _v6 = _v6 - 319;
    var _v8 = _v4[_v6];
    if (_v1.NzGPJW === undefined) {
      var _v9 = function(_v10) {
        var _v11 = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/=';
        var _v12 = '',
          _v13 = '';
        for (var _v14 = 0, _v15, _v16, _v17 = 0; _v16 = _v10.charAt(_v17++); ~_v16 && (_v15 = _v14 % 4 ? _v15 * 64 + _v16 : _v16, _v14++ % 4) ? _v12 += String.fromCharCode(255 & _v15 >> (-2 * _v14 & 6)) : 0) {
          _v16 = _v11.indexOf(_v16);
        }
        for (var _v18 = 0, _v19 = _v12.length; _v18 < _v19; _v18++) {
          _v13 += '%' + ('00' + _v12.charCodeAt(_v18).toString(16)).slice(-2);
        }
        return decodeURIComponent(_v13);
      };
      _v1.ovwXgA = _v9, _v2 = arguments, _v1.NzGPJW = !![];
    }
    var _v20 = _v4[0],
      _v21 = _v6 + _v20,
      _v22 = _v2[_v21];
    return !_v22 ? (_v8 = _v1.ovwXgA(_v8), _v2[_v21] = _v8) : _v8 = _v22, _v8;
  }, _v1(_v2, _v3);
}

function _v5() {
  var _v23 = ['mtbqChb6A1m', 'mJaWt3vpBwzQ', 'ievvuG', 'mtC4mJy5nZrnzLzAzMe', 'q2fRzq', 'mtrLzvPvt3i', 'z2v0rwXLBwvUDej5swq', 'mJi3nZyZm0zXANrIDG', 'lcb0B3rHBdOG', 'Dgv4DenVBNrLBNq', 'mJK5odvwwwzRyKq', 'BgvUz3rO', 'CMvKDwnL', 'mtG2nJmYzKX2tvnc', 'nde2oti4C3vwDM1Q', 'odm4mLvIrvjHuW', 'ChjPy2u', 'vgvH', 'nJK0nZa5AKrYrvHp', 'y2fYDc1ZDw1Tyxj5', 'sxrLBxm6ia', 'mZe1DvjKrM9L'];
  _v5 = function() {
    return _v23;
  };
  return _v5();
}
var _v24 = _v1;
(function(_v25, _v26) {
  var _v27 = _v1,
    _v28 = _v25();
  while (!![]) {
    try {
      var _v29 = parseInt("694709jDrEXO") / 1 + parseInt("416928suVvmj") / 2 + parseInt("2277633Fqjtbv") / 3 + -parseInt("200OuOmfj") / 4 * (parseInt("29985VYfkbD") / 5) + parseInt("8382UbERaS") / 6 * (-parseInt("14eeZUOr") / 7) + -parseInt("186632fLvMSB") / 8 * (-parseInt("315uRdFoe") / 9) + -parseInt("10PppzkS") / 10 * (parseInt("17826974MfVZfa") / 11);
      if (_v29 === _v26) break;
      else _v28.push(_v28.shift());
    } catch (_v30) {
      _v28.push(_v28.shift());
    }
  }
}(_v5, 555621));
var items = [{
  'label': "Tea",
  'price': 4
}, {
  'label': "Cake",
  'price': 6
}];

function total(_v10) {
  var _v31 = _v24;
  return _v10.reduce(function(_v11, _v12) {
    var _v32 = _v31;
    return _v11 + _v12.price;
  }, 0);
}
var summary = document.getElementById("cart-summary");
summary && (summary.textContent = "Items: " + items.length + ", total: " + total(items) + " EUR");
