const { newEnforcer, StringAdapter } = require("casbin");
const path = require("path");
const data = {
	policies: [
		["role:finance", "finance.report", "read"],
		["role:finance", "finance.report", "create"],
		["role:finance", "logistic.inventory", "read"],
		["role:logistic", "logistic.inventory", "read"],
		["role:logistic", "logistic.inventory", "cread"],
	],
	grouping: [
		["role:finance", "role:logistic"],
		["user:joko", "role:finance"],
		["user:dodo", "role:logistic"],
	],
};
const policyString = [
	...data.policies.map((p) => `p, ${p.join(", ")}`),
	...data.grouping.map((g) => `g, ${g.join(", ")}`),
].join("\n");

async function checkAccess() {
	// 1. Initialize Enforcer
	const adapter = new StringAdapter(policyString);
	const enforcer = await newEnforcer(
		path.join(__dirname, "model.conf"),
		adapter,
	);

	// 2. Test Case: Joko (Finance) mau buka Finance Report
	const user = "user:joko";
	// const user = "user:dodo";
	// positif test
	const permissionNeeded = "finance.report";
	const action = "read";

	// 3. Test Case: Joko (Finance) mau buka Logistik Inventory
	// positif test
	// const permissionNeeded = "logistic.inventory";
	// const action = "read";

	// 4. Test Case: Joko (Finance) mau manipulasi Logistik Inventory
	// negatif test
	// const permissionNeeded = "logistic.inventory";
	// const action = "read";

	const res = await enforcer.enforce(user, permissionNeeded, action);

	if (res) {
		console.log(`✅ Access Granted: ${user} can ${action} ${permissionNeeded}`);
	} else {
		console.log(`❌ Access Denied`);
	}
}

checkAccess();
