import { withAccounts } from './account-lab.mjs';
import { testEnrollment } from './test-enrollment.mjs';
import { testAttempts } from './test-attempts.mjs';

await withAccounts(async ({db}) => {
  await testAttempts(db);
  await testEnrollment(db);
  console.log(JSON.stringify({loginSources:true, loginWindow:true, accountSql:true}));
});
