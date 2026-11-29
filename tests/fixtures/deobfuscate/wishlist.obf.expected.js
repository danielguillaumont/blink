var _v1 = ['title', 'Saved for later', 'classList', 'wishlist-ready', 'add', 'body'];
(function(_v2, _v3) {
  var _v4 = function(_v5) {
    while (--_v5) {
      _v2.push(_v2.shift());
    }
  };
  _v4(++_v3);
}(_v1, 2));
var _v6 = function(_v7, _v8) {
  _v7 = _v7 - 0;
  var _v9 = _v1[_v7];
  return _v9;
};
document.title = "Saved for later";
document.body.classList.add("wishlist-ready");
