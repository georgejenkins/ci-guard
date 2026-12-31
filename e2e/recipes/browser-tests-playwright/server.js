require('node:http')
  .createServer((req, res) => res.setHeader('Content-Type', 'text/html').end('<title>Sample</title><h1>Hello</h1>'))
  .listen(3000, '127.0.0.1')
