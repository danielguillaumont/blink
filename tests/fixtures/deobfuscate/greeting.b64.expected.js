var _v1 = _v2;

function _v2(_v3, _v4) {
  var _v5 = _v6();
  return _v2 = function(_v7, _v8) {
    _v7 = _v7 - 326;
    var _v9 = _v5[_v7];
    if (_v2.gSDDDD === undefined) {
      var _v10 = function(_v11) {
        var _v12 = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/=';
        var _v13 = '',
          _v14 = '';
        for (var _v15 = 0, _v16, _v17, _v18 = 0; _v17 = _v11.charAt(_v18++); ~_v17 && (_v16 = _v15 % 4 ? _v16 * 64 + _v17 : _v17, _v15++ % 4) ? _v13 += String.fromCharCode(255 & _v16 >> (-2 * _v15 & 6)) : 0) {
          _v17 = _v12.indexOf(_v17);
        }
        for (var _v19 = 0, _v20 = _v13.length; _v19 < _v20; _v19++) {
          _v14 += '%' + ('00' + _v13.charCodeAt(_v19).toString(16)).slice(-2);
        }
        return decodeURIComponent(_v14);
      };
      _v2.rAjsnI = _v10, _v3 = arguments, _v2.gSDDDD = !![];
    }
    var _v21 = _v5[0],
      _v22 = _v7 + _v21,
      _v23 = _v3[_v22];
    return !_v23 ? (_v9 = _v2.rAjsnI(_v9), _v3[_v22] = _v9) : _v9 = _v23, _v9;
  }, _v2(_v3, _v4);
}(function(_v24, _v25) {
  var _v26 = _v2,
    _v27 = _v24();
  while (!![]) {
    try {
      var _v28 = parseInt("31YznJdM") / 1 * (parseInt("31164FHDtYN") / 2) + parseInt("1179969qHitjQ") / 3 + -parseInt("640524SLDwSl") / 4 * (-parseInt("10cTfroj") / 5) + parseInt("373284bRdTOX") / 6 + parseInt("2406852bOJRAd") / 7 + -parseInt("104fVXDLG") / 8 * (-parseInt("376659EdyokI") / 9) + -parseInt("18321740ZSIGIc") / 10;
      if (_v28 === _v25) break;
      else _v27.push(_v27.shift());
    } catch (_v29) {
      _v27.push(_v27.shift());
    }
  }
}(_v6, 314566));

function _v6() {
  var _v30 = ['mtbJvgzYB2O', 'v2vSy29TzsbIywnR', 'ywrK', 'mtGZmJe3ndbAu0Lhswm', 'mZeXnJrgser0wu4', 'z3jLzxrLza', 'mte3otK2oxfiAxrQuq', 'Bg9N', 'C2HVChbLCG', 'mJqWnJG1mMjpsLjbza', 'mZfzEM5kze0', 'mZC2nJu5rwr5B2Tj', 'mta0zLzyreXh', 'yM9KEq', 'y2XHC3nmAxn0', 'mZCZmJG0yLjKve9y', 'nJqWnti0u0XeD1nS', 'sgvSBg8Sia', 'DgL0Bgu'];
  _v6 = function() {
    return _v30;
  };
  return _v6();
}

function greet(_v11) {
  var _v31 = _v2,
    _v12 = "Hello, " + _v11 + '!';
  console.log(_v12), document.title = "Welcome back", document.body.classList.add("greeted");
}
greet("shopper");
