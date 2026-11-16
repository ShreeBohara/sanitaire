# slugkit

Turn titles into URL slugs and shorten text for previews.

```js
import { slugify, truncate } from 'slugkit';

slugify('Hello, World!'); // 'hello-world'
truncate('A long sentence', 6); // 'A long…'
```

Run the tests with `npm test` and the linter with `npm run lint`.
