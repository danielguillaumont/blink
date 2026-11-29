// Benign source for the deobfuscation golden tests.
function greet(name) {
  var message = "Hello, " + name + "!";
  console.log(message);
  document.title = "Welcome back";
  document.body.classList.add("greeted");
}
greet("shopper");
