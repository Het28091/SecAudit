# From an empty workspace to your first PDF

Use the installed app for project creation and imports. SecAudit works with existing reports. A link alone is insufficient. The examples here use reserved names and synthetic data.

**Trying a branch preview?** It has no DefectDojo connection. Skip to step 5 and select **Report examples**. You can compare 24 sample findings in both layouts without changing your real projects.

## 1. Create a project

After [installation](INSTALL.md), open [the local workspace](http://127.0.0.1:8090/) and sign in with your local owner password. Choose **+ New project**, enter **Juniper Library**, tick **This is a test project** for practice and select **Next**. Test projects are excluded from All projects. Select one explicitly when reviewing it.

In **Allowed domains, IP addresses and ranges**, enter **a.example.test**, **library.example.test** and **192.0.2.7** on separate allowed lines. Enter **private.example.test** under **Always exclude** and click **Create project**. These examples use reserved addresses and do not contact any site. Select Juniper Library in the project menu before uploading.

For your own reports, enter the exact domains and IPs that belong to this project. For a full link like `https://a.example.test/catalog`, use just `a.example.test`. Each entry goes on its own line. If a report contains both a hostname and an IP, check both against the approved scope. Exclusions win. Click **Create project**. SecAudit creates the engagement for you. If the service is offline, check Settings and retry with the same details once connected.

![Project scope with two domains, one reserved IP and an exclusion](02-scope.png)

## 2. Review one file at a time

Open **Upload → Choose file**. The limit is 2 MB per report. Use the files in the **guide/examples** folder of your checkout in this order. Each preview should show zero excluded and zero rejected, with accepted counts of 1, 1 and 2 respectively. The PRIVATE markers are fake and should disappear from results. Old sample dates can produce Unknown coverage.

| File | What to look for |
|---|---|
| [Nmap XML](examples/Nmap.xml) | The example has one host with one reported open port. A different file could return several observations for one host. An open port alone does not establish a vulnerability. |
| [ZAP Traditional XML](examples/ZAP.xml) | The example contains one cache policy alert. ZAP JSON and HTML reports are unsupported. |
| [Nuclei JSON](examples/Nuclei.json) | Two supported HTTP records share the same guidance at different locations. Unsupported records have a reason in the preview. |

![ZAP preview before confirmation](04-ZAP.png)

## 3. Confirm and repeat

Check the detected tool and every count. Only accepted records go through. If records are excluded, compare them with the agreed scope. If rejected, check the format and reason. Cancel if unsure. The preview expires after five minutes.

Select **Confirm** once for the file. **View results** opens only that import. Repeat the upload and confirmation for each remaining file. If a submission is **Unconfirmed**, open **History → Check DefectDojo** before retrying. A lost reply can mean the service already received the records.

## 4. Review results and gaps

Choose **Results** in the menu to see the project. The example now has four findings. Select the **Account configuration** finding for **/catalog** to inspect the evidence. Leave the decision blank if unsure. To change urgency, choose **Override priority**, select **High**, enter **Reviewed in ticket 42** as a practice reason, tick **Confirm this local decision** and click **Save decision**. Severity stays separate. Decisions are local.

![Individual results before a priority change](06-results.png)

Open **Coverage** and expand any Unknown row. If you see All projects, select Juniper Library again. A report might lack proof of completion or be over 30 days old. Not tested means an applicable check lacks recorded evidence. An empty findings list is not evidence of safety.

## 5. Export and check

Choose **Reports**, your project and **Full report**. Leave **Group repeated findings** selected for a shorter document or choose **Show every finding separately**. The executive option omits detailed sections but keeps the first actions, coverage, unresolved imports, limitations and scope.

![Report options in dark mode](09-reports.png)

Click **Print / Save as PDF**. Review the print view. A **Review** link opens one occurrence in the local workspace. For a PDF, use the print button at the top, select **Save as PDF**, choose A4 at default scale and keep all pages. Save privately. For a standalone web file, select **Download HTML** instead.

![Grouped Nuclei locations with different priorities, followed by ZAP and Nmap details](walkthrough.png)

Verify that page one lists unresolved imports and coverage gaps. Check the scope, exclusions and omitted sections before sharing. A group can contain several individual findings.
**What to do first** counts open findings outside the list, including extra occurrences in a group. With 24 open items in one group you see one example and 23 more open items. The individual layout shows up to three items. Fixed, risk accepted and false positive decisions are excluded from both the list and this count.
