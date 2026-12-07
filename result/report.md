# ZAP Scanning Report

ZAP by [Checkmarx](https://checkmarx.com/).


## Summary of Alerts

| Risk Level | Number of Alerts |
| --- | --- |
| High | 7 |
| Medium | 4 |
| Low | 15 |
| Informational | 10 |




## Insights

| Level | Reason | Site | Description | Statistic |
| --- | --- | --- | --- | --- |
| Low | Warning |  | ZAP warnings logged - see the zap.log file for details | 11    |
| Info | Informational | http://host.docker.internal:8000 | Percentage of responses with status code 2xx | 68 % |
| Info | Informational | http://host.docker.internal:8000 | Percentage of responses with status code 3xx | 7 % |
| Info | Exceeded Low | http://host.docker.internal:8000 | Percentage of responses with status code 4xx | 5 % |
| Info | Exceeded Low | http://host.docker.internal:8000 | Percentage of responses with status code 5xx | 18 % |
| Info | Informational | http://host.docker.internal:8000 | Percentage of endpoints with content type application/json | 71 % |
| Info | Informational | http://host.docker.internal:8000 | Percentage of endpoints with content type text/html | 12 % |
| Info | Informational | http://host.docker.internal:8000 | Percentage of endpoints with content type text/plain | 14 % |
| Info | Informational | http://host.docker.internal:8000 | Percentage of endpoints with method GET | 96 % |
| Info | Informational | http://host.docker.internal:8000 | Percentage of endpoints with method POST | 3 % |
| Info | Informational | http://host.docker.internal:8000 | Count of total endpoints | 63    |
| Info | Informational | http://host.docker.internal:8000 | Percentage of slow responses | 2 % |







## Alerts

| Name | Risk Level | Number of Instances |
| --- | --- | --- |
| Cloud Metadata Potentially Exposed | High | 1 |
| External Redirect | High | 1 |
| Remote File Inclusion | High | 1 |
| Remote OS Command Injection | High | 1 |
| SQL Injection | High | 3 |
| Server Side Template Injection | High | 1 |
| Server Side Template Injection (Blind) | High | 1 |
| Content Security Policy (CSP) Header Not Set | Medium | 5 |
| Directory Browsing | Medium | 1 |
| Missing Anti-clickjacking Header | Medium | 5 |
| XSLT Injection | Medium | 1 |
| A Server Error response code was returned by the server | Low | 9 |
| Application Error Disclosure | Low | 3 |
| Cookie No HttpOnly Flag | Low | Systemic |
| Cookie without SameSite Attribute | Low | Systemic |
| Cross-Origin-Embedder-Policy Header Missing or Invalid | Low | 1 |
| Cross-Origin-Opener-Policy Header Missing or Invalid | Low | 1 |
| Cross-Origin-Resource-Policy Header Missing or Invalid | Low | Systemic |
| Full Path Disclosure | Low | 3 |
| Permissions Policy Header Not Set | Low | 5 |
| Private IP Disclosure | Low | 1 |
| Server Leaks Information via "X-Powered-By" HTTP Response Header Field(s) | Low | Systemic |
| Server Leaks Version Information via "Server" HTTP Response Header Field | Low | Systemic |
| Timestamp Disclosure - Unix | Low | 1 |
| Unexpected Content-Type was returned | Low | 8 |
| X-Content-Type-Options Header Missing | Low | Systemic |
| A Client Error response code was returned by the server | Informational | 41 |
| Charset Mismatch | Informational | 1 |
| Information Disclosure - Sensitive Information in URL | Informational | 3 |
| Information Disclosure - Suspicious Comments | Informational | 1 |
| Non-Storable Content | Informational | 4 |
| Sec-Fetch-Dest Header is Missing | Informational | 4 |
| Sec-Fetch-Mode Header is Missing | Informational | 4 |
| Sec-Fetch-Site Header is Missing | Informational | 4 |
| Sec-Fetch-User Header is Missing | Informational | 4 |
| Storable and Cacheable Content | Informational | Systemic |




## Alert Detail



### [ Cloud Metadata Potentially Exposed ](https://www.zaproxy.org/docs/alerts/90034/)



##### High (Medium)

### Description

The Cloud Metadata Attack attempts to abuse a misconfigured NGINX server in order to access the instance metadata maintained by cloud service providers such as AWS, GCP and Azure.
All of these providers provide metadata via an internal unroutable IP address '169.254.169.254' - this can be exposed by incorrectly configured NGINX servers and accessed by using this IP address in the Host header field.

* URL: http://host.docker.internal:8000/latest/meta-data/
  * Node Name: `http://host.docker.internal:8000/latest/meta-data/`
  * Method: `GET`
  * Parameter: ``
  * Attack: `169.254.169.254`
  * Evidence: `instance-id
`
  * Other Info: `Based on the successful response status code cloud metadata may have been returned in the response. Check the response data to see if any cloud metadata has been returned.
The meta data returned can include information that would allow an attacker to completely compromise the system.`


Instances: 1

### Solution

Do not trust any user data in NGINX configs. In this case it is probably the use of the $host variable which is set from the 'Host' header and can be controlled by an attacker.

### Reference


* [ https://blog.nginx.org/blog/trust-no-one-perils-of-trusting-user-input ](https://blog.nginx.org/blog/trust-no-one-perils-of-trusting-user-input)


#### CWE Id: [ 1230 ](https://cwe.mitre.org/data/definitions/1230.html)


#### Source ID: 1

### [ External Redirect ](https://www.zaproxy.org/docs/alerts/20019/)



##### High (Medium)

### Description

URL redirectors represent common functionality employed by web sites to forward an incoming request to an alternate resource. This can be done for a variety of reasons and is often done to allow resources to be moved within the directory structure and to avoid breaking functionality for users that request the resource at its previous location. URL redirectors may also be used to implement load balancing, leveraging abbreviated URLs or recording outgoing links. It is this last implementation which is often used in phishing attacks as described in the example below. URL redirectors do not necessarily represent a direct security vulnerability but can be abused by attackers trying to social engineer victims into believing that they are navigating to a site other than the true destination.

* URL: http://host.docker.internal:8000/redirect%3Furl=https%253A%252F%252F5664474269757912321.owasp.org
  * Node Name: `http://host.docker.internal:8000/redirect (url)`
  * Method: `GET`
  * Parameter: `url`
  * Attack: `https://5664474269757912321.owasp.org`
  * Evidence: `https://5664474269757912321.owasp.org`
  * Other Info: `The response contains a redirect in its Location header which allows an external Url to be set.`


Instances: 1

### Solution

Assume all input is malicious. Use an "accept known good" input validation strategy, i.e., use an allow list of acceptable inputs that strictly conform to specifications. Reject any input that does not strictly conform to specifications, or transform it into something that does. Do not rely exclusively on looking for malicious or malformed inputs (i.e., do not rely on a deny list). However, deny lists can be useful for detecting potential attacks or determining which inputs are so malformed that they should be rejected outright.

When performing input validation, consider all potentially relevant properties, including length, type of input, the full range of acceptable values, missing or extra inputs, syntax, consistency across related fields, and conformance to business rules. As an example of business rule logic, "boat" may be syntactically valid because it only contains alphanumeric characters, but it is not valid if you are expecting colors such as "red" or "blue."

Use an allow list of approved URLs or domains to be used for redirection.

Use an intermediate disclaimer page that provides the user with a clear warning that they are leaving your site. Implement a long timeout before the redirect occurs, or force the user to click on the link. Be careful to avoid XSS problems when generating the disclaimer page.

When the set of acceptable objects, such as filenames or URLs, is limited or known, create a mapping from a set of fixed input values (such as numeric IDs) to the actual filenames or URLs, and reject all other inputs.

For example, ID 1 could map to "/login.asp" and ID 2 could map to "https://www.example.com/". Features such as the ESAPI AccessReferenceMap provide this capability.

Understand all the potential areas where untrusted inputs can enter your software: parameters or arguments, cookies, anything read from the network, environment variables, reverse DNS lookups, query results, request headers, URL components, e-mail, files, databases, and any external systems that provide data to the application. Remember that such inputs may be obtained indirectly through API calls.

Many open redirect problems occur because the programmer assumed that certain inputs could not be modified, such as cookies and hidden form fields.

### Reference


* [ https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html ](https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html)
* [ https://cwe.mitre.org/data/definitions/601.html ](https://cwe.mitre.org/data/definitions/601.html)


#### CWE Id: [ 601 ](https://cwe.mitre.org/data/definitions/601.html)


#### WASC Id: 38

#### Source ID: 1

### [ Remote File Inclusion ](https://www.zaproxy.org/docs/alerts/7/)



##### High (Medium)

### Description

Remote File Include (RFI) is an attack technique used to exploit "dynamic file include" mechanisms in web applications. When web applications take user input (URL, parameter value, etc.) and pass them into file include commands, the web application might be tricked into including remote files with malicious code.

Almost all web application frameworks support file inclusion. File inclusion is mainly used for packaging common code into separate files that are later referenced by main application modules. When a web application references an include file, the code in this file may be executed implicitly or explicitly by calling specific procedures. If the choice of module to load is based on elements from the HTTP request, the web application might be vulnerable to RFI.
An attacker can use RFI for:
    * Running malicious code on the server: any code in the included malicious files will be run by the server. If the file include is not executed using some wrapper, code in include files is executed in the context of the server user. This could lead to a complete system compromise.
    * Running malicious code on clients: the attacker's malicious code can manipulate the content of the response sent to the client. The attacker can embed malicious code in the response that will be run by the client (for example, JavaScript to steal the client session cookies).

PHP is particularly vulnerable to RFI attacks due to the extensive use of "file includes" in PHP programming and due to default server configurations that increase susceptibility to an RFI attack.

* URL: http://host.docker.internal:8000/fetch%3Furl=http%253A%252F%252Fwww.google.com%252F
  * Node Name: `http://host.docker.internal:8000/fetch (url)`
  * Method: `GET`
  * Parameter: `url`
  * Attack: `http://www.google.com/`
  * Evidence: `<title>Google</title>`
  * Other Info: ``


Instances: 1

### Solution

Phase: Architecture and Design
When the set of acceptable objects, such as filenames or URLs, is limited or known, create a mapping from a set of fixed input values (such as numeric IDs) to the actual filenames or URLs, and reject all other inputs.
For example, ID 1 could map to "inbox.txt" and ID 2 could map to "profile.txt". Features such as the ESAPI AccessReferenceMap provide this capability.

Phases: Architecture and Design; Operation
Run your code in a "jail" or similar sandbox environment that enforces strict boundaries between the process and the operating system. This may effectively restrict which files can be accessed in a particular directory or which commands can be executed by your software.
OS-level examples include the Unix chroot jail, AppArmor, and SELinux. In general, managed code may provide some protection. For example, java.io.FilePermission in the Java SecurityManager allows you to specify restrictions on file operations.
This may not be a feasible solution, and it only limits the impact to the operating system; the rest of your application may still be subject to compromise.
Be careful to avoid CWE-243 and other weaknesses related to jails.
For PHP, the interpreter offers restrictions such as open basedir or safe mode which can make it more difficult for an attacker to escape out of the application. Also consider Suhosin, a hardened PHP extension, which includes various options that disable some of the more dangerous PHP features.

Phase: Implementation
Assume all input is malicious. Use an "accept known good" input validation strategy, i.e., use an allow list of acceptable inputs that strictly conform to specifications. Reject any input that does not strictly conform to specifications, or transform it into something that does. Do not rely exclusively on looking for malicious or malformed inputs (i.e., do not rely on a deny list). However, deny lists can be useful for detecting potential attacks or determining which inputs are so malformed that they should be rejected outright.
When performing input validation, consider all potentially relevant properties, including length, type of input, the full range of acceptable values, missing or extra inputs, syntax, consistency across related fields, and conformance to business rules. As an example of business rule logic, "boat" may be syntactically valid because it only contains alphanumeric characters, but it is not valid if you are expecting colors such as "red" or "blue."
For filenames, use stringent allow lists that limit the character set to be used. If feasible, only allow a single "." character in the filename to avoid weaknesses such as CWE-23, and exclude directory separators such as "/" to avoid CWE-36. Use an allow list of allowable file extensions, which will help to avoid CWE-434.

Phases: Architecture and Design; Operation
Store library, include, and utility files outside of the web document root, if possible. Otherwise, store them in a separate directory and use the web server's access control capabilities to prevent attackers from directly requesting them. One common practice is to define a fixed constant in each calling program, then check for the existence of the constant in the library/include file; if the constant does not exist, then the file was directly requested, and it can exit immediately.
This significantly reduces the chance of an attacker being able to bypass any protection mechanisms that are in the base program but not in the include files. It will also reduce your attack surface.

Phases: Architecture and Design; Implementation
Understand all the potential areas where untrusted inputs can enter your software: parameters or arguments, cookies, anything read from the network, environment variables, reverse DNS lookups, query results, request headers, URL components, e-mail, files, databases, and any external systems that provide data to the application. Remember that such inputs may be obtained indirectly through API calls.
Many file inclusion problems occur because the programmer assumed that certain inputs could not be modified, especially for cookies and URL components.

### Reference


* [ https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/07-Input_Validation_Testing/11.2-Testing_for_Remote_File_Inclusion ](https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/07-Input_Validation_Testing/11.2-Testing_for_Remote_File_Inclusion)
* [ https://cwe.mitre.org/data/definitions/98.html ](https://cwe.mitre.org/data/definitions/98.html)


#### CWE Id: [ 98 ](https://cwe.mitre.org/data/definitions/98.html)


#### WASC Id: 5

#### Source ID: 1

### [ Remote OS Command Injection ](https://www.zaproxy.org/docs/alerts/90020/)



##### High (Medium)

### Description

Attack technique used for unauthorized execution of operating system commands. This attack is possible when an application accepts untrusted input to build operating system commands in an insecure manner involving improper data sanitization, and/or improper calling of external programs.

* URL: http://host.docker.internal:8000/ping%3Fhost=127.0.0.1%2526cat+%252Fetc%252Fpasswd%2526
  * Node Name: `http://host.docker.internal:8000/ping (host)`
  * Method: `GET`
  * Parameter: `host`
  * Attack: `127.0.0.1&cat /etc/passwd&`
  * Evidence: `root:*:0:0`
  * Other Info: `The scan rule was able to retrieve the content of a file or command by sending [127.0.0.1&cat /etc/passwd&] to the operating system running this application.`


Instances: 1

### Solution

If at all possible, use library calls rather than external processes to recreate the desired functionality.

Run your code in a "jail" or similar sandbox environment that enforces strict boundaries between the process and the operating system. This may effectively restrict which files can be accessed in a particular directory or which commands can be executed by your software.

OS-level examples include the Unix chroot jail, AppArmor, and SELinux. In general, managed code may provide some protection. For example, java.io.FilePermission in the Java SecurityManager allows you to specify restrictions on file operations.
This may not be a feasible solution, and it only limits the impact to the operating system; the rest of your application may still be subject to compromise.

For any data that will be used to generate a command to be executed, keep as much of that data out of external control as possible. For example, in web applications, this may require storing the command locally in the session's state instead of sending it out to the client in a hidden form field.

Use a vetted library or framework that does not allow this weakness to occur or provides constructs that make this weakness easier to avoid.

For example, consider using the ESAPI Encoding control or a similar tool, library, or framework. These will help the programmer encode outputs in a manner less prone to error.

If you need to use dynamically-generated query strings or commands in spite of the risk, properly quote arguments and escape any special characters within those arguments. The most conservative approach is to escape or filter all characters that do not pass an extremely strict allow list (such as everything that is not alphanumeric or white space). If some special characters are still needed, such as white space, wrap each argument in quotes after the escaping/filtering step. Be careful of argument injection.

If the program to be executed allows arguments to be specified within an input file or from standard input, then consider using that mode to pass arguments instead of the command line.

If available, use structured mechanisms that automatically enforce the separation between data and code. These mechanisms may be able to provide the relevant quoting, encoding, and validation automatically, instead of relying on the developer to provide this capability at every point where output is generated.

Some languages offer multiple functions that can be used to invoke commands. Where possible, identify any function that invokes a command shell using a single string, and replace it with a function that requires individual arguments. These functions typically perform appropriate quoting and filtering of arguments. For example, in C, the system() function accepts a string that contains the entire command to be executed, whereas execl(), execve(), and others require an array of strings, one for each argument. In Windows, CreateProcess() only accepts one command at a time. In Perl, if system() is provided with an array of arguments, then it will quote each of the arguments.

Assume all input is malicious. Use an "accept known good" input validation strategy, i.e., use an allow list of acceptable inputs that strictly conform to specifications. Reject any input that does not strictly conform to specifications, or transform it into something that does. Do not rely exclusively on looking for malicious or malformed inputs (i.e., do not rely on a deny list). However, deny lists can be useful for detecting potential attacks or determining which inputs are so malformed that they should be rejected outright.

When performing input validation, consider all potentially relevant properties, including length, type of input, the full range of acceptable values, missing or extra inputs, syntax, consistency across related fields, and conformance to business rules. As an example of business rule logic, "boat" may be syntactically valid because it only contains alphanumeric characters, but it is not valid if you are expecting colors such as "red" or "blue."

When constructing OS command strings, use stringent allow lists that limit the character set based on the expected value of the parameter in the request. This will indirectly limit the scope of an attack, but this technique is less important than proper output encoding and escaping.

Note that proper output encoding, escaping, and quoting is the most effective solution for preventing OS command injection, although input validation may provide some defense-in-depth. This is because it effectively limits what will appear in output. Input validation will not always prevent OS command injection, especially if you are required to support free-form text fields that could contain arbitrary characters. For example, when invoking a mail program, you might need to allow the subject field to contain otherwise-dangerous inputs like ";" and ">" characters, which would need to be escaped or otherwise handled. In this case, stripping the character might reduce the risk of OS command injection, but it would produce incorrect behavior because the subject field would not be recorded as the user intended. This might seem to be a minor inconvenience, but it could be more important when the program relies on well-structured subject lines in order to pass messages to other components.

Even if you make a mistake in your validation (such as forgetting one out of 100 input fields), appropriate encoding is still likely to protect you from injection-based attacks. As long as it is not done in isolation, input validation is still a useful technique, since it may significantly reduce your attack surface, allow you to detect some attacks, and provide other security benefits that proper encoding does not address.

### Reference


* [ https://cwe.mitre.org/data/definitions/78.html ](https://cwe.mitre.org/data/definitions/78.html)
* [ https://owasp.org/www-community/attacks/Command_Injection ](https://owasp.org/www-community/attacks/Command_Injection)


#### CWE Id: [ 78 ](https://cwe.mitre.org/data/definitions/78.html)


#### WASC Id: 31

#### Source ID: 1

### [ SQL Injection ](https://www.zaproxy.org/docs/alerts/40018/)



##### High (Low)

### Description

SQL injection may be possible.

* URL: http://host.docker.internal:8000/search%3Fname=%2527
  * Node Name: `http://host.docker.internal:8000/search (name)`
  * Method: `GET`
  * Parameter: `name`
  * Attack: `'`
  * Evidence: `HTTP/1.1 500 Internal Server Error`
  * Other Info: ``
* URL: http://host.docker.internal:8000/user%3Fusername=%2527
  * Node Name: `http://host.docker.internal:8000/user (username)`
  * Method: `GET`
  * Parameter: `username`
  * Attack: `'`
  * Evidence: `HTTP/1.1 500 Internal Server Error`
  * Other Info: ``
* URL: http://host.docker.internal:8000/sqli_blind%3Fusername=admin%2527+AND+%25271%2527%253D%25271%2527+--+
  * Node Name: `http://host.docker.internal:8000/sqli_blind (username)`
  * Method: `GET`
  * Parameter: `username`
  * Attack: `admin' AND '1'='1' -- `
  * Evidence: ``
  * Other Info: `The page results were successfully manipulated using the boolean conditions [admin' AND '1'='1' -- ] and [admin' AND '1'='2' -- ]
The parameter value being modified was stripped from the HTML output for the purposes of the comparison.
Data was returned for the original parameter.
The vulnerability was detected by successfully restricting the data originally returned, by manipulating the parameter.`


Instances: 3

### Solution

Do not trust client side input, even if there is client side validation in place.
In general, type check all data on the server side.
If the application uses JDBC, use PreparedStatement or CallableStatement, with parameters passed by '?'
If the application uses ASP, use ADO Command Objects with strong type checking and parameterized queries.
If database Stored Procedures can be used, use them.
Do *not* concatenate strings into queries in the stored procedure, or use 'exec', 'exec immediate', or equivalent functionality!
Do not create dynamic SQL queries using simple string concatenation.
Escape all data received from the client.
Apply an 'allow list' of allowed characters, or a 'deny list' of disallowed characters in user input.
Apply the principle of least privilege by using the least privileged database user possible.
In particular, avoid using the 'sa' or 'db-owner' database users. This does not eliminate SQL injection, but minimizes its impact.
Grant the minimum database access that is necessary for the application.

### Reference


* [ https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html ](https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html)


#### CWE Id: [ 89 ](https://cwe.mitre.org/data/definitions/89.html)


#### WASC Id: 19

#### Source ID: 1

### [ Server Side Template Injection ](https://www.zaproxy.org/docs/alerts/90035/)



##### High (High)

### Description

When the user input is inserted in the template instead of being used as argument in rendering is evaluated by the template engine. Depending on the template engine it can lead to remote code execution.

* URL: http://host.docker.internal:8000/greet%3Fname=zj%257B%257B3389*7957%257D%257Dzj
  * Node Name: `http://host.docker.internal:8000/greet (name)`
  * Method: `GET`
  * Parameter: `name`
  * Attack: `zj{{3389*7957}}zj`
  * Evidence: ``
  * Other Info: `Proof found at [http://host.docker.internal:8000/greet?name=world]
content:
[<p>Hello zj26966273zj</p>date: Tue, 11 Aug 2026 08:57:19 GMT
server: uvicorn
content-length: 25
content-type: text/html; charset=utf-8
server: Apache/2.4.1 (Unix) PHP/5.3.1
x-powered-by: PHP/5.3.1
set-cookie: SESSIONID=abc123; Path=/
]`


Instances: 1

### Solution

Instead of inserting the user input in the template, use it as rendering argument.

### Reference


* [ https://portswigger.net/research/server-side-template-injection ](https://portswigger.net/research/server-side-template-injection)


#### CWE Id: [ 1336 ](https://cwe.mitre.org/data/definitions/1336.html)


#### WASC Id: 20

#### Source ID: 1

### [ Server Side Template Injection (Blind) ](https://www.zaproxy.org/docs/alerts/90036/)



##### High (High)

### Description

When the user input is inserted in the template instead of being used as argument in rendering is evaluated by the template engine. Depending on the template engine it can lead to remote code execution.

* URL: http://host.docker.internal:8000/calc%3Fexpr=1+1
  * Node Name: `http://host.docker.internal:8000/calc (expr)`
  * Method: `GET`
  * Parameter: `expr`
  * Attack: `{{__import__("subprocess").check_output("sleep 15", shell=True)}}`
  * Evidence: ``
  * Other Info: ``


Instances: 1

### Solution

Instead of inserting the user input in the template, use it as rendering argument.

### Reference


* [ https://portswigger.net/research/server-side-template-injection ](https://portswigger.net/research/server-side-template-injection)


#### CWE Id: [ 1336 ](https://cwe.mitre.org/data/definitions/1336.html)


#### WASC Id: 20

#### Source ID: 1

### [ Content Security Policy (CSP) Header Not Set ](https://www.zaproxy.org/docs/alerts/10038/)



##### Medium (High)

### Description

Content Security Policy (CSP) is an added layer of security that helps to detect and mitigate certain types of attacks, including Cross Site Scripting (XSS) and data injection attacks. These attacks are used for everything from data theft to site defacement or distribution of malware. CSP provides a set of standard HTTP headers that allow website owners to declare approved sources of content that browsers should be allowed to load on that page — covered types are JavaScript, CSS, HTML frames, fonts, images and embeddable objects such as Java applets, ActiveX, audio and video files.

* URL: http://host.docker.internal:8000/always200%3Fq=x
  * Node Name: `http://host.docker.internal:8000/always200 (q)`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: ``
  * Other Info: ``
* URL: http://host.docker.internal:8000/files/
  * Node Name: `http://host.docker.internal:8000/files/`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: ``
  * Other Info: ``
* URL: http://host.docker.internal:8000/greet%3Fname=world
  * Node Name: `http://host.docker.internal:8000/greet (name)`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: ``
  * Other Info: ``
* URL: http://host.docker.internal:8000/info
  * Node Name: `http://host.docker.internal:8000/info`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: ``
  * Other Info: ``
* URL: http://host.docker.internal:8000/render%3Ftpl=hello
  * Node Name: `http://host.docker.internal:8000/render (tpl)`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: ``
  * Other Info: ``


Instances: 5

### Solution

Ensure that your web server, application server, load balancer, etc. is configured to set the Content-Security-Policy header.

### Reference


* [ https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CSP ](https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CSP)
* [ https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html ](https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html)
* [ https://www.w3.org/TR/CSP/ ](https://www.w3.org/TR/CSP/)
* [ https://w3c.github.io/webappsec-csp/ ](https://w3c.github.io/webappsec-csp/)
* [ https://web.dev/articles/csp ](https://web.dev/articles/csp)
* [ https://caniuse.com/#feat=contentsecuritypolicy ](https://caniuse.com/#feat=contentsecuritypolicy)
* [ https://content-security-policy.com/ ](https://content-security-policy.com/)


#### CWE Id: [ 693 ](https://cwe.mitre.org/data/definitions/693.html)


#### WASC Id: 15

#### Source ID: 3

### [ Directory Browsing ](https://www.zaproxy.org/docs/alerts/10033/)



##### Medium (Medium)

### Description

It is possible to view a listing of the directory contents. Directory listings may reveal hidden scripts, include files, backup source files, etc., which can be accessed to reveal sensitive information.

* URL: http://host.docker.internal:8000/files/
  * Node Name: `http://host.docker.internal:8000/files/`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `<title>Index of /files</title>`
  * Other Info: `Web server identified: Apache 2`


Instances: 1

### Solution

Configure the web server to disable directory browsing.

### Reference


* [ https://cwe.mitre.org/data/definitions/548.html ](https://cwe.mitre.org/data/definitions/548.html)


#### CWE Id: [ 548 ](https://cwe.mitre.org/data/definitions/548.html)


#### WASC Id: 16

#### Source ID: 3

### [ Missing Anti-clickjacking Header ](https://www.zaproxy.org/docs/alerts/10020/)



##### Medium (Medium)

### Description

The response does not protect against 'ClickJacking' attacks. It should include either Content-Security-Policy with 'frame-ancestors' directive or X-Frame-Options.

* URL: http://host.docker.internal:8000/always200%3Fq=x
  * Node Name: `http://host.docker.internal:8000/always200 (q)`
  * Method: `GET`
  * Parameter: `x-frame-options`
  * Attack: ``
  * Evidence: ``
  * Other Info: ``
* URL: http://host.docker.internal:8000/files/
  * Node Name: `http://host.docker.internal:8000/files/`
  * Method: `GET`
  * Parameter: `x-frame-options`
  * Attack: ``
  * Evidence: ``
  * Other Info: ``
* URL: http://host.docker.internal:8000/greet%3Fname=world
  * Node Name: `http://host.docker.internal:8000/greet (name)`
  * Method: `GET`
  * Parameter: `x-frame-options`
  * Attack: ``
  * Evidence: ``
  * Other Info: ``
* URL: http://host.docker.internal:8000/info
  * Node Name: `http://host.docker.internal:8000/info`
  * Method: `GET`
  * Parameter: `x-frame-options`
  * Attack: ``
  * Evidence: ``
  * Other Info: ``
* URL: http://host.docker.internal:8000/render%3Ftpl=hello
  * Node Name: `http://host.docker.internal:8000/render (tpl)`
  * Method: `GET`
  * Parameter: `x-frame-options`
  * Attack: ``
  * Evidence: ``
  * Other Info: ``


Instances: 5

### Solution

Modern Web browsers support the Content-Security-Policy and X-Frame-Options HTTP headers. Ensure one of them is set on all web pages returned by your site/app.
If you expect the page to be framed only by pages on your server (e.g. it's part of a FRAMESET) then you'll want to use SAMEORIGIN, otherwise if you never expect the page to be framed, you should use DENY. Alternatively consider implementing Content Security Policy's "frame-ancestors" directive.

### Reference


* [ https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/X-Frame-Options ](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/X-Frame-Options)


#### CWE Id: [ 1021 ](https://cwe.mitre.org/data/definitions/1021.html)


#### WASC Id: 15

#### Source ID: 3

### [ XSLT Injection ](https://www.zaproxy.org/docs/alerts/90017/)



##### Medium (Medium)

### Description

Injection using XSL transformations may be possible, and may allow an attacker to read system information, read and write files, or execute arbitrary code.

* URL: http://host.docker.internal:8000/xslt%3Fdata=%253Cxsl%253Avalue-of+select%253D%2522system-property%2528%2527xsl%253Avendor%2527%2529%2522%252F%253E
  * Node Name: `http://host.docker.internal:8000/xslt (data)`
  * Method: `GET`
  * Parameter: `data`
  * Attack: `<xsl:value-of select="system-property('xsl:vendor')"/>`
  * Evidence: `libxslt`
  * Other Info: `The XSLT processor vendor name "libxslt" was returned after an injection request.`


Instances: 1

### Solution

Sanitize and analyze every user input coming from any client-side.

### Reference


* [ https://hacktricks.wiki/en/pentesting-web/xslt-server-side-injection-extensible-stylesheet-language-transformations.html ](https://hacktricks.wiki/en/pentesting-web/xslt-server-side-injection-extensible-stylesheet-language-transformations.html)


#### CWE Id: [ 91 ](https://cwe.mitre.org/data/definitions/91.html)


#### WASC Id: 23

#### Source ID: 1

### [ A Server Error response code was returned by the server ](https://www.zaproxy.org/docs/alerts/100000/)



##### Low (High)

### Description

A response code of 500 was returned by the server.
This may indicate that the application is failing to handle unexpected input correctly.
Raised by the 'Alert on HTTP Response Code Error' script

* URL: http://host.docker.internal:8000/calc%3Fexpr=1+1
  * Node Name: `http://host.docker.internal:8000/calc (expr)`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `500`
  * Other Info: ``
* URL: http://host.docker.internal:8000/fetch%3Furl=http://host.docker.internal:8000/info
  * Node Name: `http://host.docker.internal:8000/fetch (url)`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `500`
  * Other Info: ``
* URL: http://host.docker.internal:8000/greet%3Fname=zj%257B%25238643*1472%257Dzj
  * Node Name: `http://host.docker.internal:8000/greet (name)`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `500`
  * Other Info: ``
* URL: http://host.docker.internal:8000/ping%3Fhost=%2500
  * Node Name: `http://host.docker.internal:8000/ping (host)`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `500`
  * Other Info: ``
* URL: http://host.docker.internal:8000/search%3Fname=5%253BURL%253D%2527https%253A%252F%252F5664474269757912321.owasp.org%2527
  * Node Name: `http://host.docker.internal:8000/search (name)`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `500`
  * Other Info: ``
* URL: http://host.docker.internal:8000/user%3Fusername=5%253BURL%253D%2527https%253A%252F%252F5664474269757912321.owasp.org%2527
  * Node Name: `http://host.docker.internal:8000/user (username)`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `500`
  * Other Info: ``
* URL: http://host.docker.internal:8000/xslt%3Fdata=%2522%253E%253C%2521--%2523EXEC+cmd%253D%2522ls+%252F%2522--%253E%253C
  * Node Name: `http://host.docker.internal:8000/xslt (data)`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `500`
  * Other Info: ``
* URL: http://host.docker.internal:8000/xml
  * Node Name: `http://host.docker.internal:8000/xml`
  * Method: `POST`
  * Parameter: ``
  * Attack: ``
  * Evidence: `500`
  * Other Info: ``
* URL: http://host.docker.internal:8000/xml/
  * Node Name: `http://host.docker.internal:8000/xml/`
  * Method: `POST`
  * Parameter: ``
  * Attack: ``
  * Evidence: `500`
  * Other Info: ``


Instances: 9

### Solution



### Reference



#### CWE Id: [ 388 ](https://cwe.mitre.org/data/definitions/388.html)


#### WASC Id: 20

#### Source ID: 4

### [ Application Error Disclosure ](https://www.zaproxy.org/docs/alerts/90022/)



##### Low (Medium)

### Description

This page contains an error/warning message that may disclose sensitive information like the location of the file that produced the unhandled exception. This information can be used to launch further attacks against the web application. The alert could be a false positive if the error message is found inside a documentation page.

* URL: http://host.docker.internal:8000/calc%3Fexpr=1+1
  * Node Name: `http://host.docker.internal:8000/calc (expr)`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `HTTP/1.1 500 Internal Server Error`
  * Other Info: ``
* URL: http://host.docker.internal:8000/fetch%3Furl=http://host.docker.internal:8000/info
  * Node Name: `http://host.docker.internal:8000/fetch (url)`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `HTTP/1.1 500 Internal Server Error`
  * Other Info: ``
* URL: http://host.docker.internal:8000/xml
  * Node Name: `http://host.docker.internal:8000/xml`
  * Method: `POST`
  * Parameter: ``
  * Attack: ``
  * Evidence: `HTTP/1.1 500 Internal Server Error`
  * Other Info: ``


Instances: 3

### Solution

Review the source code of this page. Implement custom error pages. Consider implementing a mechanism to provide a unique error reference/identifier to the client (browser) while logging the details on the server side and not exposing them to the user.

### Reference



#### CWE Id: [ 550 ](https://cwe.mitre.org/data/definitions/550.html)


#### WASC Id: 13

#### Source ID: 3

### [ Cookie No HttpOnly Flag ](https://www.zaproxy.org/docs/alerts/10010/)



##### Low (Medium)

### Description

A cookie has been set without the HttpOnly flag, which means that the cookie can be accessed by JavaScript. If a malicious script can be run on this page then the cookie will be accessible and can be transmitted to another site. If this is a session cookie then session hijacking may be possible.

* URL: http://host.docker.internal:8000/home
  * Node Name: `http://host.docker.internal:8000/home`
  * Method: `GET`
  * Parameter: `SESSIONID`
  * Attack: ``
  * Evidence: `set-cookie: SESSIONID`
  * Other Info: ``
* URL: http://host.docker.internal:8000/ping%3Fhost=127.0.0.1
  * Node Name: `http://host.docker.internal:8000/ping (host)`
  * Method: `GET`
  * Parameter: `SESSIONID`
  * Attack: ``
  * Evidence: `set-cookie: SESSIONID`
  * Other Info: ``
* URL: http://host.docker.internal:8000/redirect%3Furl=/home
  * Node Name: `http://host.docker.internal:8000/redirect (url)`
  * Method: `GET`
  * Parameter: `SESSIONID`
  * Attack: ``
  * Evidence: `set-cookie: SESSIONID`
  * Other Info: ``
* URL: http://host.docker.internal:8000/track%3Fref=site
  * Node Name: `http://host.docker.internal:8000/track (ref)`
  * Method: `GET`
  * Parameter: `SESSIONID`
  * Attack: ``
  * Evidence: `set-cookie: SESSIONID`
  * Other Info: ``
* URL: http://host.docker.internal:8000/user%3Fusername=admin
  * Node Name: `http://host.docker.internal:8000/user (username)`
  * Method: `GET`
  * Parameter: `SESSIONID`
  * Attack: ``
  * Evidence: `set-cookie: SESSIONID`
  * Other Info: ``

Instances: Systemic


### Solution

Ensure that the HttpOnly flag is set for all cookies.

### Reference


* [ https://owasp.org/www-community/HttpOnly ](https://owasp.org/www-community/HttpOnly)


#### CWE Id: [ 1004 ](https://cwe.mitre.org/data/definitions/1004.html)


#### WASC Id: 13

#### Source ID: 3

### [ Cookie without SameSite Attribute ](https://www.zaproxy.org/docs/alerts/10054/)



##### Low (Medium)

### Description

A cookie has been set without the SameSite attribute, which means that the cookie can be sent as a result of a 'cross-site' request. The SameSite attribute is an effective counter measure to cross-site request forgery, cross-site script inclusion, and timing attacks.

* URL: http://host.docker.internal:8000/home
  * Node Name: `http://host.docker.internal:8000/home`
  * Method: `GET`
  * Parameter: `SESSIONID`
  * Attack: ``
  * Evidence: `set-cookie: SESSIONID`
  * Other Info: ``
* URL: http://host.docker.internal:8000/ping%3Fhost=127.0.0.1
  * Node Name: `http://host.docker.internal:8000/ping (host)`
  * Method: `GET`
  * Parameter: `SESSIONID`
  * Attack: ``
  * Evidence: `set-cookie: SESSIONID`
  * Other Info: ``
* URL: http://host.docker.internal:8000/search%3Fname=admin
  * Node Name: `http://host.docker.internal:8000/search (name)`
  * Method: `GET`
  * Parameter: `SESSIONID`
  * Attack: ``
  * Evidence: `set-cookie: SESSIONID`
  * Other Info: ``
* URL: http://host.docker.internal:8000/track%3Fref=site
  * Node Name: `http://host.docker.internal:8000/track (ref)`
  * Method: `GET`
  * Parameter: `SESSIONID`
  * Attack: ``
  * Evidence: `set-cookie: SESSIONID`
  * Other Info: ``
* URL: http://host.docker.internal:8000/user%3Fusername=admin
  * Node Name: `http://host.docker.internal:8000/user (username)`
  * Method: `GET`
  * Parameter: `SESSIONID`
  * Attack: ``
  * Evidence: `set-cookie: SESSIONID`
  * Other Info: ``

Instances: Systemic


### Solution

Ensure that the SameSite attribute is set to either 'lax' or ideally 'strict' for all cookies.

### Reference


* [ https://datatracker.ietf.org/doc/html/draft-ietf-httpbis-cookie-same-site ](https://datatracker.ietf.org/doc/html/draft-ietf-httpbis-cookie-same-site)


#### CWE Id: [ 1275 ](https://cwe.mitre.org/data/definitions/1275.html)


#### WASC Id: 13

#### Source ID: 3

### [ Cross-Origin-Embedder-Policy Header Missing or Invalid ](https://www.zaproxy.org/docs/alerts/90004/)



##### Low (Medium)

### Description

Cross-Origin-Embedder-Policy header is a response header that prevents a document from loading any cross-origin resources that don't explicitly grant the document permission (using CORP or CORS).

* URL: http://host.docker.internal:8000/greet%3Fname=world
  * Node Name: `http://host.docker.internal:8000/greet (name)`
  * Method: `GET`
  * Parameter: `Cross-Origin-Embedder-Policy`
  * Attack: ``
  * Evidence: ``
  * Other Info: ``


Instances: 1

### Solution

Ensure that the application/web server sets the Cross-Origin-Embedder-Policy header appropriately, and that it sets the Cross-Origin-Embedder-Policy header to 'require-corp' for documents.
If possible, ensure that the end user uses a standards-compliant and modern web browser that supports the Cross-Origin-Embedder-Policy header (https://caniuse.com/mdn-http_headers_cross-origin-embedder-policy).

### Reference


* [ https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Cross-Origin-Embedder-Policy ](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Cross-Origin-Embedder-Policy)


#### CWE Id: [ 693 ](https://cwe.mitre.org/data/definitions/693.html)


#### WASC Id: 14

#### Source ID: 3

### [ Cross-Origin-Opener-Policy Header Missing or Invalid ](https://www.zaproxy.org/docs/alerts/90004/)



##### Low (Medium)

### Description

Cross-Origin-Opener-Policy header is a response header that allows a site to control if others included documents share the same browsing context. Sharing the same browsing context with untrusted documents might lead to data leak.

* URL: http://host.docker.internal:8000/greet%3Fname=world
  * Node Name: `http://host.docker.internal:8000/greet (name)`
  * Method: `GET`
  * Parameter: `Cross-Origin-Opener-Policy`
  * Attack: ``
  * Evidence: ``
  * Other Info: ``


Instances: 1

### Solution

Ensure that the application/web server sets the Cross-Origin-Opener-Policy header appropriately, and that it sets the Cross-Origin-Opener-Policy header to 'same-origin' for documents.
'same-origin-allow-popups' is considered as less secured and should be avoided.
If possible, ensure that the end user uses a standards-compliant and modern web browser that supports the Cross-Origin-Opener-Policy header (https://caniuse.com/mdn-http_headers_cross-origin-opener-policy).

### Reference


* [ https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Cross-Origin-Opener-Policy ](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Cross-Origin-Opener-Policy)


#### CWE Id: [ 693 ](https://cwe.mitre.org/data/definitions/693.html)


#### WASC Id: 14

#### Source ID: 3

### [ Cross-Origin-Resource-Policy Header Missing or Invalid ](https://www.zaproxy.org/docs/alerts/90004/)



##### Low (Medium)

### Description

Cross-Origin-Resource-Policy header is an opt-in header designed to counter side-channels attacks like Spectre. Resource should be specifically set as shareable amongst different origins.

* URL: http://host.docker.internal:8000/greet%3Fname=world
  * Node Name: `http://host.docker.internal:8000/greet (name)`
  * Method: `GET`
  * Parameter: `Cross-Origin-Resource-Policy`
  * Attack: ``
  * Evidence: ``
  * Other Info: ``
* URL: http://host.docker.internal:8000/ping%3Fhost=127.0.0.1
  * Node Name: `http://host.docker.internal:8000/ping (host)`
  * Method: `GET`
  * Parameter: `Cross-Origin-Resource-Policy`
  * Attack: ``
  * Evidence: ``
  * Other Info: ``
* URL: http://host.docker.internal:8000/search%3Fname=admin
  * Node Name: `http://host.docker.internal:8000/search (name)`
  * Method: `GET`
  * Parameter: `Cross-Origin-Resource-Policy`
  * Attack: ``
  * Evidence: ``
  * Other Info: ``
* URL: http://host.docker.internal:8000/track%3Fref=site
  * Node Name: `http://host.docker.internal:8000/track (ref)`
  * Method: `GET`
  * Parameter: `Cross-Origin-Resource-Policy`
  * Attack: ``
  * Evidence: ``
  * Other Info: ``
* URL: http://host.docker.internal:8000/user%3Fusername=admin
  * Node Name: `http://host.docker.internal:8000/user (username)`
  * Method: `GET`
  * Parameter: `Cross-Origin-Resource-Policy`
  * Attack: ``
  * Evidence: ``
  * Other Info: ``

Instances: Systemic


### Solution

Ensure that the application/web server sets the Cross-Origin-Resource-Policy header appropriately, and that it sets the Cross-Origin-Resource-Policy header to 'same-origin' for all web pages.
'same-site' is considered as less secured and should be avoided.
If resources must be shared, set the header to 'cross-origin'.
If possible, ensure that the end user uses a standards-compliant and modern web browser that supports the Cross-Origin-Resource-Policy header (https://caniuse.com/mdn-http_headers_cross-origin-resource-policy).

### Reference


* [ https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Cross-Origin-Embedder-Policy ](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Cross-Origin-Embedder-Policy)


#### CWE Id: [ 693 ](https://cwe.mitre.org/data/definitions/693.html)


#### WASC Id: 14

#### Source ID: 3

### [ Full Path Disclosure ](https://www.zaproxy.org/docs/alerts/110009/)



##### Low (Low)

### Description

The full path of files which might be sensitive has been exposed to the client.

* URL: http://host.docker.internal:8000/calc%3Fexpr=1+1
  * Node Name: `http://host.docker.internal:8000/calc (expr)`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `/Users/`
  * Other Info: ``
* URL: http://host.docker.internal:8000/fetch%3Furl=http://host.docker.internal:8000/info
  * Node Name: `http://host.docker.internal:8000/fetch (url)`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `/Users/`
  * Other Info: ``
* URL: http://host.docker.internal:8000/xml
  * Node Name: `http://host.docker.internal:8000/xml`
  * Method: `POST`
  * Parameter: ``
  * Attack: ``
  * Evidence: `/Users/`
  * Other Info: ``


Instances: 3

### Solution

Disable directory browsing in your web server. Refer to the web server documentation.

### Reference


* [ https://owasp.org/www-community/attacks/Full_Path_Disclosure ](https://owasp.org/www-community/attacks/Full_Path_Disclosure)


#### CWE Id: [ 209 ](https://cwe.mitre.org/data/definitions/209.html)


#### WASC Id: 13

#### Source ID: 3

### [ Permissions Policy Header Not Set ](https://www.zaproxy.org/docs/alerts/10063/)



##### Low (Medium)

### Description

Permissions Policy Header is an added layer of security that helps to restrict from unauthorized access or usage of browser/client features by web resources. This policy ensures the user privacy by limiting or specifying the features of the browsers can be used by the web resources. Permissions Policy provides a set of standard HTTP headers that allow website owners to limit which features of browsers can be used by the page such as camera, microphone, location, full screen etc.

* URL: http://host.docker.internal:8000/always200%3Fq=x
  * Node Name: `http://host.docker.internal:8000/always200 (q)`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: ``
  * Other Info: ``
* URL: http://host.docker.internal:8000/files/
  * Node Name: `http://host.docker.internal:8000/files/`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: ``
  * Other Info: ``
* URL: http://host.docker.internal:8000/greet%3Fname=world
  * Node Name: `http://host.docker.internal:8000/greet (name)`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: ``
  * Other Info: ``
* URL: http://host.docker.internal:8000/info
  * Node Name: `http://host.docker.internal:8000/info`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: ``
  * Other Info: ``
* URL: http://host.docker.internal:8000/render%3Ftpl=hello
  * Node Name: `http://host.docker.internal:8000/render (tpl)`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: ``
  * Other Info: ``


Instances: 5

### Solution

Ensure that your web server, application server, load balancer, etc. is configured to set the Permissions-Policy header.

### Reference


* [ https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Permissions-Policy ](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Permissions-Policy)
* [ https://developer.chrome.com/blog/feature-policy/ ](https://developer.chrome.com/blog/feature-policy/)
* [ https://scotthelme.co.uk/a-new-security-header-feature-policy/ ](https://scotthelme.co.uk/a-new-security-header-feature-policy/)
* [ https://w3c.github.io/webappsec-feature-policy/ ](https://w3c.github.io/webappsec-feature-policy/)
* [ https://www.smashingmagazine.com/2018/12/feature-policy/ ](https://www.smashingmagazine.com/2018/12/feature-policy/)


#### CWE Id: [ 693 ](https://cwe.mitre.org/data/definitions/693.html)


#### WASC Id: 15

#### Source ID: 3

### [ Private IP Disclosure ](https://www.zaproxy.org/docs/alerts/2/)



##### Low (Medium)

### Description

A private IP (such as 10.x.x.x, 172.x.x.x, 192.168.x.x) or an Amazon EC2 private hostname (for example, ip-10-0-56-78) has been found in the HTTP response body. This information might be helpful for further attacks targeting internal systems.

* URL: http://host.docker.internal:8000/info
  * Node Name: `http://host.docker.internal:8000/info`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `10.0.0.15`
  * Other Info: `10.0.0.15
`


Instances: 1

### Solution

Remove the private IP address from the HTTP response body. For comments, use JSP/ASP/PHP comment instead of HTML/JavaScript comment which can be seen by client browsers.

### Reference


* [ https://datatracker.ietf.org/doc/html/rfc1918 ](https://datatracker.ietf.org/doc/html/rfc1918)


#### CWE Id: [ 497 ](https://cwe.mitre.org/data/definitions/497.html)


#### WASC Id: 13

#### Source ID: 3

### [ Server Leaks Information via "X-Powered-By" HTTP Response Header Field(s) ](https://www.zaproxy.org/docs/alerts/10037/)



##### Low (Medium)

### Description

The web/application server is leaking information via one or more "X-Powered-By" HTTP response headers. Access to such information may facilitate attackers identifying other frameworks/components your web application is reliant upon and the vulnerabilities such components may be subject to.

* URL: http://host.docker.internal:8000/home
  * Node Name: `http://host.docker.internal:8000/home`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `x-powered-by: PHP/5.3.1`
  * Other Info: ``
* URL: http://host.docker.internal:8000/ping%3Fhost=127.0.0.1
  * Node Name: `http://host.docker.internal:8000/ping (host)`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `x-powered-by: PHP/5.3.1`
  * Other Info: ``
* URL: http://host.docker.internal:8000/redirect%3Furl=/home
  * Node Name: `http://host.docker.internal:8000/redirect (url)`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `x-powered-by: PHP/5.3.1`
  * Other Info: ``
* URL: http://host.docker.internal:8000/track%3Fref=site
  * Node Name: `http://host.docker.internal:8000/track (ref)`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `x-powered-by: PHP/5.3.1`
  * Other Info: ``
* URL: http://host.docker.internal:8000/user%3Fusername=admin
  * Node Name: `http://host.docker.internal:8000/user (username)`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `x-powered-by: PHP/5.3.1`
  * Other Info: ``

Instances: Systemic


### Solution

Ensure that your web server, application server, load balancer, etc. is configured to suppress "X-Powered-By" headers.

### Reference


* [ https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/01-Information_Gathering/08-Fingerprint_Web_Application_Framework ](https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/01-Information_Gathering/08-Fingerprint_Web_Application_Framework)
* [ https://www.troyhunt.com/shhh-dont-let-your-response-headers/ ](https://www.troyhunt.com/shhh-dont-let-your-response-headers/)


#### CWE Id: [ 497 ](https://cwe.mitre.org/data/definitions/497.html)


#### WASC Id: 13

#### Source ID: 3

### [ Server Leaks Version Information via "Server" HTTP Response Header Field ](https://www.zaproxy.org/docs/alerts/10036/)



##### Low (High)

### Description

The web/application server is leaking version information via the "Server" HTTP response header. Access to such information may facilitate attackers identifying other vulnerabilities your web/application server is subject to.

* URL: http://host.docker.internal:8000/greet%3Fname=world
  * Node Name: `http://host.docker.internal:8000/greet (name)`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `Apache/2.4.1 (Unix) PHP/5.3.1`
  * Other Info: ``
* URL: http://host.docker.internal:8000/home
  * Node Name: `http://host.docker.internal:8000/home`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `Apache/2.4.1 (Unix) PHP/5.3.1`
  * Other Info: ``
* URL: http://host.docker.internal:8000/ping%3Fhost=127.0.0.1
  * Node Name: `http://host.docker.internal:8000/ping (host)`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `Apache/2.4.1 (Unix) PHP/5.3.1`
  * Other Info: ``
* URL: http://host.docker.internal:8000/track%3Fref=site
  * Node Name: `http://host.docker.internal:8000/track (ref)`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `Apache/2.4.1 (Unix) PHP/5.3.1`
  * Other Info: ``
* URL: http://host.docker.internal:8000/user%3Fusername=admin
  * Node Name: `http://host.docker.internal:8000/user (username)`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `Apache/2.4.1 (Unix) PHP/5.3.1`
  * Other Info: ``

Instances: Systemic


### Solution

Ensure that your web server, application server, load balancer, etc. is configured to suppress the "Server" header or provide generic details.

### Reference


* [ https://httpd.apache.org/docs/current/mod/core.html#servertokens ](https://httpd.apache.org/docs/current/mod/core.html#servertokens)
* [ https://learn.microsoft.com/en-us/previous-versions/msp-n-p/ff648552(v=pandp.10) ](https://learn.microsoft.com/en-us/previous-versions/msp-n-p/ff648552(v=pandp.10))
* [ https://www.troyhunt.com/shhh-dont-let-your-response-headers/ ](https://www.troyhunt.com/shhh-dont-let-your-response-headers/)


#### CWE Id: [ 497 ](https://cwe.mitre.org/data/definitions/497.html)


#### WASC Id: 13

#### Source ID: 3

### [ Timestamp Disclosure - Unix ](https://www.zaproxy.org/docs/alerts/10096/)



##### Low (Low)

### Description

A timestamp was disclosed by the application/web server. - Unix

* URL: http://host.docker.internal:8000/info
  * Node Name: `http://host.docker.internal:8000/info`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `1710000000`
  * Other Info: `1710000000, which evaluates to: 2024-03-09 16:00:00.`


Instances: 1

### Solution

Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.

### Reference


* [ https://cwe.mitre.org/data/definitions/200.html ](https://cwe.mitre.org/data/definitions/200.html)


#### CWE Id: [ 497 ](https://cwe.mitre.org/data/definitions/497.html)


#### WASC Id: 13

#### Source ID: 3

### [ Unexpected Content-Type was returned ](https://www.zaproxy.org/docs/alerts/100001/)



##### Low (High)

### Description

A Content-Type of text/html was returned by the server.
This is not one of the types expected to be returned by an API.
Raised by the 'Alert on Unexpected Content Types' script

* URL: http://host.docker.internal:8000/always200
  * Node Name: `http://host.docker.internal:8000/always200`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `text/html`
  * Other Info: ``
* URL: http://host.docker.internal:8000/always200%3Fq=x
  * Node Name: `http://host.docker.internal:8000/always200 (q)`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `text/html`
  * Other Info: ``
* URL: http://host.docker.internal:8000/always200/
  * Node Name: `http://host.docker.internal:8000/always200/`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `text/html`
  * Other Info: ``
* URL: http://host.docker.internal:8000/files/
  * Node Name: `http://host.docker.internal:8000/files/`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `text/html`
  * Other Info: ``
* URL: http://host.docker.internal:8000/greet%3Fname=world
  * Node Name: `http://host.docker.internal:8000/greet (name)`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `text/html`
  * Other Info: ``
* URL: http://host.docker.internal:8000/info
  * Node Name: `http://host.docker.internal:8000/info`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `text/html`
  * Other Info: ``
* URL: http://host.docker.internal:8000/info/
  * Node Name: `http://host.docker.internal:8000/info/`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `text/html`
  * Other Info: ``
* URL: http://host.docker.internal:8000/render%3Ftpl=hello
  * Node Name: `http://host.docker.internal:8000/render (tpl)`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `text/html`
  * Other Info: ``


Instances: 8

### Solution



### Reference




#### Source ID: 4

### [ X-Content-Type-Options Header Missing ](https://www.zaproxy.org/docs/alerts/10021/)



##### Low (Medium)

### Description

The Anti-MIME-Sniffing header X-Content-Type-Options was not set to 'nosniff'. This allows older versions of Internet Explorer and Chrome to perform MIME-sniffing on the response body, potentially causing the response body to be interpreted and displayed as a content type other than the declared content type. Current (early 2014) and legacy versions of Firefox will use the declared content type (if one is set), rather than performing MIME-sniffing.

* URL: http://host.docker.internal:8000/greet%3Fname=world
  * Node Name: `http://host.docker.internal:8000/greet (name)`
  * Method: `GET`
  * Parameter: `x-content-type-options`
  * Attack: ``
  * Evidence: ``
  * Other Info: `This issue still applies to error type pages (401, 403, 500, etc.) as those pages are often still affected by injection issues, in which case there is still concern for browsers sniffing pages away from their actual content type.
At "High" threshold this scan rule will not alert on client or server error responses.`
* URL: http://host.docker.internal:8000/ping%3Fhost=127.0.0.1
  * Node Name: `http://host.docker.internal:8000/ping (host)`
  * Method: `GET`
  * Parameter: `x-content-type-options`
  * Attack: ``
  * Evidence: ``
  * Other Info: `This issue still applies to error type pages (401, 403, 500, etc.) as those pages are often still affected by injection issues, in which case there is still concern for browsers sniffing pages away from their actual content type.
At "High" threshold this scan rule will not alert on client or server error responses.`
* URL: http://host.docker.internal:8000/search%3Fname=admin
  * Node Name: `http://host.docker.internal:8000/search (name)`
  * Method: `GET`
  * Parameter: `x-content-type-options`
  * Attack: ``
  * Evidence: ``
  * Other Info: `This issue still applies to error type pages (401, 403, 500, etc.) as those pages are often still affected by injection issues, in which case there is still concern for browsers sniffing pages away from their actual content type.
At "High" threshold this scan rule will not alert on client or server error responses.`
* URL: http://host.docker.internal:8000/track%3Fref=site
  * Node Name: `http://host.docker.internal:8000/track (ref)`
  * Method: `GET`
  * Parameter: `x-content-type-options`
  * Attack: ``
  * Evidence: ``
  * Other Info: `This issue still applies to error type pages (401, 403, 500, etc.) as those pages are often still affected by injection issues, in which case there is still concern for browsers sniffing pages away from their actual content type.
At "High" threshold this scan rule will not alert on client or server error responses.`
* URL: http://host.docker.internal:8000/user%3Fusername=admin
  * Node Name: `http://host.docker.internal:8000/user (username)`
  * Method: `GET`
  * Parameter: `x-content-type-options`
  * Attack: ``
  * Evidence: ``
  * Other Info: `This issue still applies to error type pages (401, 403, 500, etc.) as those pages are often still affected by injection issues, in which case there is still concern for browsers sniffing pages away from their actual content type.
At "High" threshold this scan rule will not alert on client or server error responses.`

Instances: Systemic


### Solution

Ensure that the application/web server sets the Content-Type header appropriately, and that it sets the X-Content-Type-Options header to 'nosniff' for all web pages.
If possible, ensure that the end user uses a standards-compliant and modern web browser that does not perform MIME-sniffing at all, or that can be directed by the web application/web server to not perform MIME-sniffing.

### Reference


* [ https://learn.microsoft.com/en-us/previous-versions/windows/internet-explorer/ie-developer/compatibility/gg622941(v=vs.85) ](https://learn.microsoft.com/en-us/previous-versions/windows/internet-explorer/ie-developer/compatibility/gg622941(v=vs.85))
* [ https://owasp.org/www-community/Security_Headers ](https://owasp.org/www-community/Security_Headers)


#### CWE Id: [ 693 ](https://cwe.mitre.org/data/definitions/693.html)


#### WASC Id: 15

#### Source ID: 3

### [ A Client Error response code was returned by the server ](https://www.zaproxy.org/docs/alerts/100000/)



##### Informational (High)

### Description

A response code of 404 was returned by the server.
This may indicate that the application is failing to handle unexpected input correctly.
Raised by the 'Alert on HTTP Response Code Error' script

* URL: http://host.docker.internal:8000
  * Node Name: `http://host.docker.internal:8000`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `404`
  * Other Info: ``
* URL: http://host.docker.internal:8000/
  * Node Name: `http://host.docker.internal:8000/`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `404`
  * Other Info: ``
* URL: http://host.docker.internal:8000/%2522/%253E%253Cxsl:value-of%2520select=%2522system-property('xsl:vendor'&29%2522/%253E%253C!--
  * Node Name: `http://host.docker.internal:8000/"/><xsl:value-of select="system-property('xsl:vendor')"/><!--`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `404`
  * Other Info: ``
* URL: http://host.docker.internal:8000/%2522%253E%253C!--
  * Node Name: `http://host.docker.internal:8000/"><!--`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `404`
  * Other Info: ``
* URL: http://host.docker.internal:8000/6083455562016743443
  * Node Name: `http://host.docker.internal:8000/6083455562016743443`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `404`
  * Other Info: ``
* URL: http://host.docker.internal:8000/%253C
  * Node Name: `http://host.docker.internal:8000/<`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `404`
  * Other Info: ``
* URL: http://host.docker.internal:8000/%253C!--
  * Node Name: `http://host.docker.internal:8000/<!--`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `404`
  * Other Info: ``
* URL: http://host.docker.internal:8000/WEkYdSwnTVwbabCpAOIrnTYIeXYcZgFPoIXeKIdcQPfxVhrgfTBGlSmnZONppKIbjcMNirlMMELCdYgjoQKdsrfyofseCLxZKAdVEeKkHxndGAlkBSKCeyTCgJtOmHjwGoQcMLQZwXpFfNZlZTTnUODoFGaJEySTyEJRPWjpKCKHObXmecIvmQGuQSQQtOYvnYaZwhdZRWjXsYHnWaEbpcZbTYlKWcJaPqRMuJkRMclLGYEQasDnHFKlMyfsPZhGIcUeBclbMRnVUmebFpkvLCWrjaeqshPQFeGiEFStHHlniQinNaGZtlLkvbplbVGVwebqJqZyCjAtJYxoaTYdLeXhYkmJhJBQZPJVIbQwLDUKuhdKXDCxFKEUdfaALuNZIpTQlCjCYrvvmFguHqZbOOcbaFfVSamVPvcHBvLZwCKMTFhhfBWYuiPPfiMTAmuJBdEpIGlDqiDMDiUThQUGOyOfuJfJDWKAqtGGauSYfeJNocmTWmpYQHHHvsLGNDfgKDfjfCfFVcnRlDBcjCiBbkCLMAwJcMLLpmhePrWaaKPagGjNIgwHPwRHVGJAKjBaaSVgEDSGLEWAPnNZvsZhXuQPKlfVRZpRqBnjJMKflSXoRXHfuBBCPrrvCrcjITiTrKIvVkvvygMuDvZBUHwpOAZusXhomRPWtIhdFCClymHiAYuduBGyCXGpMbAruXiefdccOfSWTBeNjNtTOFfdratNxHHFCrGKDkIrJxfnoxnsasJADyFVcWxTdnDjkmywnpfEFSiwSQhjxHQlTmysvhOnXdKuchAGwmygrCkYupfWPcxUjhgYtmRyWZgyTcxIOafnuAAaLAkdPUIhwNKGVGFELujpqYMoiRNnSkCOxOvOgCReNbajvioAbXQLodgHkNQUmMjtsQqheWJclxRkHNtBBsMxSuqohkstbkLuMmyODIVSsLFMQDiPgInlwdETFKKOFaJjdeoelnuVWtdNhGkERxgZyGrkpSHBttHCKfTWTEyVpVuLRiAUtcEOdDDcnJcMSvxZdmdrfbqGHbevMseaFNNDyltMCoxrsfqwiVmstrbEXuYEXpgDdAOettZjRsaOFDHgTckVyRjOXAiHCVMtelGRpILKQTwUbHlFFGLxkEJqYJcfBICJwZpkoxGwnWEqVExNROaJRwFgIBMJfPKTuskBsrnmLbBRxgyaAvsbQUoFuwfINpuEjxvhtcyhsjSUYolegBdGNbYDEAgmQayEQrKutRRAZGpcRbnYMhdoPHaHNxCptCUeGEaTpygtVrQnmYNaRHJOJxSxsRHlMuDwhhQySoXApEpMvPLGUnwEPsjNjeLuFIbRFJIOsGjNKhjDXPjFjxBaYtocikVgWRPrCtxoqiQfmlPyfpkWAjOixeJBpDgHwUKZAnFqOBuEavtVBGYdfWOQqQKwZGUfHMyBDOJMtkRwxgPJPumLPbcPtTOZLxVoWQWualQldYgNAaHYvmApNNPyYDMcxKJZXqRWANBVmUnVcjxCeBTXMZwNHUoipUbYdqponUuxGoTaidolTkbcbZxagmXkSlTPCmbJeLWXhEDVJYGAtsYLStRLrHrXeLptDARkvlpKTfTmKCvQqNUpmVZEuwVVFXbaaYdbsEperTYZrfnXRINWQrMsllHSlsokHNOVETjbrWCGGGSgAECwvuFsXvJRRHeiMSfDoBCJTIphLjUWWsoaqtmKgrbwJYLQLCCfwdxWNQXtNtXkqxTRLyPgNKqFlwOBGdfmVAWAeFNkSlCfwcOqWOAreGfgdHJDjSjDHfNonOZADVVjchXuXYafDlkhbtJFukvVgxTHHMGKJdoQsAPMkPRkFQmxZyclxcvdIMhXePtPRPxfiqTxERfjYSPffETaDfVYyeTsnFKXkLEPpcXhEUAhaUDxOWCGDUYvwedBXwIIGgpFuRvbSiiMfeNiPfuQpmrUNNpaVMfMeiHxShdKPjEmOUaWXWZPvSKZnkToyYqiwsLwmRVeXOFKHEMlnakgGfSuLMVvTwbSPKBdWmUWHVmsQDMDJLouregfQRfqRxeTfbLNePOdEJrDRjGlRUnevdlosMjUQWdRVZdnLYppMvrImVrinbkx
  * Node Name: `http://host.docker.internal:8000/WEkYdSwnTVwbabCpAOIrnTYIeXYcZgFPoIXeKIdcQPfxVhrgfTBGlSmnZONppKIbjcMNirlMMELCdYgjoQKdsrfyofseCLxZKAdVEeKkHxndGAlkBSKCeyTCgJtOmHjwGoQcMLQZwXpFfNZlZTTnUODoFGaJEySTyEJRPWjpKCKHObXmecIvmQGuQSQQtOYvnYaZwhdZRWjXsYHnWaEbpcZbTYlKWcJaPqRMuJkRMclLGYEQasDnHFKlMyfsPZhGIcUeBclbMRnVUmebFpkvLCWrjaeqshPQFeGiEFStHHlniQinNaGZtlLkvbplbVGVwebqJqZyCjAtJYxoaTYdLeXhYkmJhJBQZPJVIbQwLDUKuhdKXDCxFKEUdfaALuNZIpTQlCjCYrvvmFguHqZbOOcbaFfVSamVPvcHBvLZwCKMTFhhfBWYuiPPfiMTAmuJBdEpIGlDqiDMDiUThQUGOyOfuJfJDWKAqtGGauSYfeJNocmTWmpYQHHHvsLGNDfgKDfjfCfFVcnRlDBcjCiBbkCLMAwJcMLLpmhePrWaaKPagGjNIgwHPwRHVGJAKjBaaSVgEDSGLEWAPnNZvsZhXuQPKlfVRZpRqBnjJMKflSXoRXHfuBBCPrrvCrcjITiTrKIvVkvvygMuDvZBUHwpOAZusXhomRPWtIhdFCClymHiAYuduBGyCXGpMbAruXiefdccOfSWTBeNjNtTOFfdratNxHHFCrGKDkIrJxfnoxnsasJADyFVcWxTdnDjkmywnpfEFSiwSQhjxHQlTmysvhOnXdKuchAGwmygrCkYupfWPcxUjhgYtmRyWZgyTcxIOafnuAAaLAkdPUIhwNKGVGFELujpqYMoiRNnSkCOxOvOgCReNbajvioAbXQLodgHkNQUmMjtsQqheWJclxRkHNtBBsMxSuqohkstbkLuMmyODIVSsLFMQDiPgInlwdETFKKOFaJjdeoelnuVWtdNhGkERxgZyGrkpSHBttHCKfTWTEyVpVuLRiAUtcEOdDDcnJcMSvxZdmdrfbqGHbevMseaFNNDyltMCoxrsfqwiVmstrbEXuYEXpgDdAOettZjRsaOFDHgTckVyRjOXAiHCVMtelGRpILKQTwUbHlFFGLxkEJqYJcfBICJwZpkoxGwnWEqVExNROaJRwFgIBMJfPKTuskBsrnmLbBRxgyaAvsbQUoFuwfINpuEjxvhtcyhsjSUYolegBdGNbYDEAgmQayEQrKutRRAZGpcRbnYMhdoPHaHNxCptCUeGEaTpygtVrQnmYNaRHJOJxSxsRHlMuDwhhQySoXApEpMvPLGUnwEPsjNjeLuFIbRFJIOsGjNKhjDXPjFjxBaYtocikVgWRPrCtxoqiQfmlPyfpkWAjOixeJBpDgHwUKZAnFqOBuEavtVBGYdfWOQqQKwZGUfHMyBDOJMtkRwxgPJPumLPbcPtTOZLxVoWQWualQldYgNAaHYvmApNNPyYDMcxKJZXqRWANBVmUnVcjxCeBTXMZwNHUoipUbYdqponUuxGoTaidolTkbcbZxagmXkSlTPCmbJeLWXhEDVJYGAtsYLStRLrHrXeLptDARkvlpKTfTmKCvQqNUpmVZEuwVVFXbaaYdbsEperTYZrfnXRINWQrMsllHSlsokHNOVETjbrWCGGGSgAECwvuFsXvJRRHeiMSfDoBCJTIphLjUWWsoaqtmKgrbwJYLQLCCfwdxWNQXtNtXkqxTRLyPgNKqFlwOBGdfmVAWAeFNkSlCfwcOqWOAreGfgdHJDjSjDHfNonOZADVVjchXuXYafDlkhbtJFukvVgxTHHMGKJdoQsAPMkPRkFQmxZyclxcvdIMhXePtPRPxfiqTxERfjYSPffETaDfVYyeTsnFKXkLEPpcXhEUAhaUDxOWCGDUYvwedBXwIIGgpFuRvbSiiMfeNiPfuQpmrUNNpaVMfMeiHxShdKPjEmOUaWXWZPvSKZnkToyYqiwsLwmRVeXOFKHEMlnakgGfSuLMVvTwbSPKBdWmUWHVmsQDMDJLouregfQRfqRxeTfbLNePOdEJrDRjGlRUnevdlosMjUQWdRVZdnLYppMvrImVrinbkx`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `404`
  * Other Info: ``
* URL: http://host.docker.internal:8000/ZAP
  * Node Name: `http://host.docker.internal:8000/ZAP`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `404`
  * Other Info: ``
* URL: http://host.docker.internal:8000/ZAP%2520%25251!s%25252!s%25253!s%25254!s%25255!s%25256!s%25257!s%25258!s%25259!s%2510!s%2511!s%2512!s%2513!s%2514!s%2515!s%2516!s%2517!s%2518!s%2519!s%2520!s%2521!n%2522!n%2523!n%2524!n%2525!n%2526!n%2527!n%2528!n%2529!n%2530!n%2531!n%2532!n%2533!n%2534!n%2535!n%2536!n%2537!n%2538!n%2539!n%2540!n%250A
  * Node Name: `http://host.docker.internal:8000/ZAP %1!s%2!s%3!s%4!s%5!s%6!s%7!s%8!s%9!s!s!s!s!s!s!s!s!s!s!s !s!!n"!n#!n$!n%!n&!n'!n(!n)!n0!n1!n2!n3!n4!n5!n6!n7!n8!n9!n@!n
`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `404`
  * Other Info: ``
* URL: http://host.docker.internal:8000/ZAP%2525n%2525s%2525n%2525s%2525n%2525s%2525n%2525s%2525n%2525s%2525n%2525s%2525n%2525s%2525n%2525s%2525n%2525s%2525n%2525s%2525n%2525s%2525n%2525s%2525n%2525s%2525n%2525s%2525n%2525s%2525n%2525s%2525n%2525s%2525n%2525s%2525n%2525s%2525n%2525s%250A
  * Node Name: `http://host.docker.internal:8000/ZAP%n%s%n%s%n%s%n%s%n%s%n%s%n%s%n%s%n%s%n%s%n%s%n%s%n%s%n%s%n%s%n%s%n%s%n%s%n%s%n%s
`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `404`
  * Other Info: ``
* URL: http://host.docker.internal:8000/actuator/4997050830154528731
  * Node Name: `http://host.docker.internal:8000/actuator/4997050830154528731`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `404`
  * Other Info: ``
* URL: http://host.docker.internal:8000/calc
  * Node Name: `http://host.docker.internal:8000/calc`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `422`
  * Other Info: ``
* URL: http://host.docker.internal:8000/calc/
  * Node Name: `http://host.docker.internal:8000/calc/`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `422`
  * Other Info: ``
* URL: http://host.docker.internal:8000/fetch
  * Node Name: `http://host.docker.internal:8000/fetch`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `422`
  * Other Info: ``
* URL: http://host.docker.internal:8000/fetch/
  * Node Name: `http://host.docker.internal:8000/fetch/`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `422`
  * Other Info: ``
* URL: http://host.docker.internal:8000/files/3867608400803810666
  * Node Name: `http://host.docker.internal:8000/files/3867608400803810666`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `404`
  * Other Info: ``
* URL: http://host.docker.internal:8000/files/actuator/health
  * Node Name: `http://host.docker.internal:8000/files/actuator/health`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `404`
  * Other Info: ``
* URL: http://host.docker.internal:8000/greet
  * Node Name: `http://host.docker.internal:8000/greet`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `422`
  * Other Info: ``
* URL: http://host.docker.internal:8000/greet/
  * Node Name: `http://host.docker.internal:8000/greet/`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `422`
  * Other Info: ``
* URL: http://host.docker.internal:8000/home
  * Node Name: `http://host.docker.internal:8000/home`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `404`
  * Other Info: ``
* URL: http://host.docker.internal:8000/home/
  * Node Name: `http://host.docker.internal:8000/home/`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `404`
  * Other Info: ``
* URL: http://host.docker.internal:8000/ping
  * Node Name: `http://host.docker.internal:8000/ping`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `422`
  * Other Info: ``
* URL: http://host.docker.internal:8000/ping/
  * Node Name: `http://host.docker.internal:8000/ping/`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `422`
  * Other Info: ``
* URL: http://host.docker.internal:8000/redirect
  * Node Name: `http://host.docker.internal:8000/redirect`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `422`
  * Other Info: ``
* URL: http://host.docker.internal:8000/redirect%3Furl=/home
  * Node Name: `http://host.docker.internal:8000/redirect (url)`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `404`
  * Other Info: ``
* URL: http://host.docker.internal:8000/redirect/
  * Node Name: `http://host.docker.internal:8000/redirect/`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `422`
  * Other Info: ``
* URL: http://host.docker.internal:8000/render
  * Node Name: `http://host.docker.internal:8000/render`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `422`
  * Other Info: ``
* URL: http://host.docker.internal:8000/render/
  * Node Name: `http://host.docker.internal:8000/render/`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `422`
  * Other Info: ``
* URL: http://host.docker.internal:8000/search
  * Node Name: `http://host.docker.internal:8000/search`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `422`
  * Other Info: ``
* URL: http://host.docker.internal:8000/search/
  * Node Name: `http://host.docker.internal:8000/search/`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `422`
  * Other Info: ``
* URL: http://host.docker.internal:8000/sqli_blind
  * Node Name: `http://host.docker.internal:8000/sqli_blind`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `422`
  * Other Info: ``
* URL: http://host.docker.internal:8000/sqli_blind/
  * Node Name: `http://host.docker.internal:8000/sqli_blind/`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `422`
  * Other Info: ``
* URL: http://host.docker.internal:8000/sqli_soft
  * Node Name: `http://host.docker.internal:8000/sqli_soft`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `422`
  * Other Info: ``
* URL: http://host.docker.internal:8000/sqli_soft/
  * Node Name: `http://host.docker.internal:8000/sqli_soft/`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `422`
  * Other Info: ``
* URL: http://host.docker.internal:8000/track
  * Node Name: `http://host.docker.internal:8000/track`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `422`
  * Other Info: ``
* URL: http://host.docker.internal:8000/track/
  * Node Name: `http://host.docker.internal:8000/track/`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `422`
  * Other Info: ``
* URL: http://host.docker.internal:8000/user
  * Node Name: `http://host.docker.internal:8000/user`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `422`
  * Other Info: ``
* URL: http://host.docker.internal:8000/user/
  * Node Name: `http://host.docker.internal:8000/user/`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `422`
  * Other Info: ``
* URL: http://host.docker.internal:8000/xslt
  * Node Name: `http://host.docker.internal:8000/xslt`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `422`
  * Other Info: ``
* URL: http://host.docker.internal:8000/xslt/
  * Node Name: `http://host.docker.internal:8000/xslt/`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `422`
  * Other Info: ``


Instances: 41

### Solution



### Reference



#### CWE Id: [ 388 ](https://cwe.mitre.org/data/definitions/388.html)


#### WASC Id: 20

#### Source ID: 4

### [ Charset Mismatch ](https://www.zaproxy.org/docs/alerts/90011/)



##### Informational (Low)

### Description

This check identifies responses where the HTTP Content-Type header declares a charset different from the charset defined by the body of the HTML or XML. When there's a charset mismatch between the HTTP header and content body Web browsers can be forced into an undesirable content-sniffing mode to determine the content's correct character set.

An attacker could manipulate content on the page to be interpreted in an encoding of their choice. For example, if an attacker can control content at the beginning of the page, they could inject script using UTF-7 encoded text and manipulate some browsers into interpreting that text.

* URL: http://host.docker.internal:8000/xslt%3Fdata=hi
  * Node Name: `http://host.docker.internal:8000/xslt (data)`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: ``
  * Other Info: `There was a charset mismatch between the HTTP Header and the XML encoding declaration: [utf-8] and [null] do not match.`


Instances: 1

### Solution

Force UTF-8 for all text content in both the HTTP header and meta tags in HTML or encoding declarations in XML.

### Reference


* [ https://code.google.com/archive/p/browsersec/wikis/Part2.wiki#Character_set_handling_and_detection ](https://code.google.com/archive/p/browsersec/wikis/Part2.wiki#Character_set_handling_and_detection)


#### CWE Id: [ 436 ](https://cwe.mitre.org/data/definitions/436.html)


#### WASC Id: 15

#### Source ID: 3

### [ Information Disclosure - Sensitive Information in URL ](https://www.zaproxy.org/docs/alerts/10024/)



##### Informational (Medium)

### Description

The request appeared to contain sensitive information leaked in the URL. This can violate PCI and most organizational compliance policies. You can configure the list of strings for this check to add or remove values specific to your environment.

* URL: http://host.docker.internal:8000/sqli_blind%3Fusername=admin
  * Node Name: `http://host.docker.internal:8000/sqli_blind (username)`
  * Method: `GET`
  * Parameter: `username`
  * Attack: ``
  * Evidence: `username`
  * Other Info: `The URL contains potentially sensitive information. The following string was found via the pattern: user
username`
* URL: http://host.docker.internal:8000/sqli_soft%3Fusername=admin
  * Node Name: `http://host.docker.internal:8000/sqli_soft (username)`
  * Method: `GET`
  * Parameter: `username`
  * Attack: ``
  * Evidence: `username`
  * Other Info: `The URL contains potentially sensitive information. The following string was found via the pattern: user
username`
* URL: http://host.docker.internal:8000/user%3Fusername=admin
  * Node Name: `http://host.docker.internal:8000/user (username)`
  * Method: `GET`
  * Parameter: `username`
  * Attack: ``
  * Evidence: `username`
  * Other Info: `The URL contains potentially sensitive information. The following string was found via the pattern: user
username`


Instances: 3

### Solution

Do not pass sensitive information in URIs.

### Reference



#### CWE Id: [ 598 ](https://cwe.mitre.org/data/definitions/598.html)


#### WASC Id: 13

#### Source ID: 3

### [ Information Disclosure - Suspicious Comments ](https://www.zaproxy.org/docs/alerts/10027/)



##### Informational (Medium)

### Description

The response appears to contain suspicious comments which may help an attacker.

* URL: http://host.docker.internal:8000/info
  * Node Name: `http://host.docker.internal:8000/info`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `<!-- TODO: remove hardcoded a`
  * Other Info: `The following pattern was used: \bTODO\b and was detected in likely comment: "<!-- TODO: remove hardcoded admin password before release -->", see evidence field for the suspicious comment/snippet.`


Instances: 1

### Solution

Remove all comments that return information that may help an attacker and fix any underlying problems they refer to.

### Reference



#### CWE Id: [ 615 ](https://cwe.mitre.org/data/definitions/615.html)


#### WASC Id: 13

#### Source ID: 3

### [ Non-Storable Content ](https://www.zaproxy.org/docs/alerts/10049/)



##### Informational (Medium)

### Description

The response contents are not storable by caching components such as proxy servers. If the response does not contain sensitive, personal or user-specific information, it may benefit from being stored and cached, to improve performance.

* URL: http://host.docker.internal:8000/calc%3Fexpr=1+1
  * Node Name: `http://host.docker.internal:8000/calc (expr)`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `500`
  * Other Info: ``
* URL: http://host.docker.internal:8000/fetch%3Furl=http://host.docker.internal:8000/info
  * Node Name: `http://host.docker.internal:8000/fetch (url)`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `500`
  * Other Info: ``
* URL: http://host.docker.internal:8000/redirect%3Furl=/home
  * Node Name: `http://host.docker.internal:8000/redirect (url)`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `307`
  * Other Info: ``
* URL: http://host.docker.internal:8000/xml
  * Node Name: `http://host.docker.internal:8000/xml`
  * Method: `POST`
  * Parameter: ``
  * Attack: ``
  * Evidence: `500`
  * Other Info: ``


Instances: 4

### Solution

The content may be marked as storable by ensuring that the following conditions are satisfied:
The request method must be understood by the cache and defined as being cacheable ("GET", "HEAD", and "POST" are currently defined as cacheable)
The response status code must be understood by the cache (one of the 1XX, 2XX, 3XX, 4XX, or 5XX response classes are generally understood)
The "no-store" cache directive must not appear in the request or response header fields
For caching by "shared" caches such as "proxy" caches, the "private" response directive must not appear in the response
For caching by "shared" caches such as "proxy" caches, the "Authorization" header field must not appear in the request, unless the response explicitly allows it (using one of the "must-revalidate", "public", or "s-maxage" Cache-Control response directives)
In addition to the conditions above, at least one of the following conditions must also be satisfied by the response:
It must contain an "Expires" header field
It must contain a "max-age" response directive
For "shared" caches such as "proxy" caches, it must contain a "s-maxage" response directive
It must contain a "Cache Control Extension" that allows it to be cached
It must have a status code that is defined as cacheable by default (200, 203, 204, 206, 300, 301, 404, 405, 410, 414, 501).

### Reference


* [ https://datatracker.ietf.org/doc/html/rfc7234 ](https://datatracker.ietf.org/doc/html/rfc7234)
* [ https://datatracker.ietf.org/doc/html/rfc7231 ](https://datatracker.ietf.org/doc/html/rfc7231)
* [ https://www.w3.org/Protocols/rfc2616/rfc2616-sec13.html ](https://www.w3.org/Protocols/rfc2616/rfc2616-sec13.html)


#### CWE Id: [ 524 ](https://cwe.mitre.org/data/definitions/524.html)


#### WASC Id: 13

#### Source ID: 3

### [ Sec-Fetch-Dest Header is Missing ](https://www.zaproxy.org/docs/alerts/90005/)



##### Informational (High)

### Description

Specifies how and where the data would be used. For instance, if the value is audio, then the requested resource must be audio data and not any other type of resource.

* URL: http://host.docker.internal:8000/calc%3Fexpr=1+1
  * Node Name: `http://host.docker.internal:8000/calc (expr)`
  * Method: `GET`
  * Parameter: `Sec-Fetch-Dest`
  * Attack: ``
  * Evidence: ``
  * Other Info: ``
* URL: http://host.docker.internal:8000/home
  * Node Name: `http://host.docker.internal:8000/home`
  * Method: `GET`
  * Parameter: `Sec-Fetch-Dest`
  * Attack: ``
  * Evidence: ``
  * Other Info: ``
* URL: http://host.docker.internal:8000/ping%3Fhost=127.0.0.1
  * Node Name: `http://host.docker.internal:8000/ping (host)`
  * Method: `GET`
  * Parameter: `Sec-Fetch-Dest`
  * Attack: ``
  * Evidence: ``
  * Other Info: ``
* URL: http://host.docker.internal:8000/user%3Fusername=admin
  * Node Name: `http://host.docker.internal:8000/user (username)`
  * Method: `GET`
  * Parameter: `Sec-Fetch-Dest`
  * Attack: ``
  * Evidence: ``
  * Other Info: ``


Instances: 4

### Solution

Ensure that Sec-Fetch-Dest header is included in request headers.

### Reference


* [ https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Sec-Fetch-Dest ](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Sec-Fetch-Dest)


#### CWE Id: [ 352 ](https://cwe.mitre.org/data/definitions/352.html)


#### WASC Id: 9

#### Source ID: 3

### [ Sec-Fetch-Mode Header is Missing ](https://www.zaproxy.org/docs/alerts/90005/)



##### Informational (High)

### Description

Allows to differentiate between requests for navigating between HTML pages and requests for loading resources like images, audio etc.

* URL: http://host.docker.internal:8000/calc%3Fexpr=1+1
  * Node Name: `http://host.docker.internal:8000/calc (expr)`
  * Method: `GET`
  * Parameter: `Sec-Fetch-Mode`
  * Attack: ``
  * Evidence: ``
  * Other Info: ``
* URL: http://host.docker.internal:8000/home
  * Node Name: `http://host.docker.internal:8000/home`
  * Method: `GET`
  * Parameter: `Sec-Fetch-Mode`
  * Attack: ``
  * Evidence: ``
  * Other Info: ``
* URL: http://host.docker.internal:8000/ping%3Fhost=127.0.0.1
  * Node Name: `http://host.docker.internal:8000/ping (host)`
  * Method: `GET`
  * Parameter: `Sec-Fetch-Mode`
  * Attack: ``
  * Evidence: ``
  * Other Info: ``
* URL: http://host.docker.internal:8000/user%3Fusername=admin
  * Node Name: `http://host.docker.internal:8000/user (username)`
  * Method: `GET`
  * Parameter: `Sec-Fetch-Mode`
  * Attack: ``
  * Evidence: ``
  * Other Info: ``


Instances: 4

### Solution

Ensure that Sec-Fetch-Mode header is included in request headers.

### Reference


* [ https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Sec-Fetch-Mode ](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Sec-Fetch-Mode)


#### CWE Id: [ 352 ](https://cwe.mitre.org/data/definitions/352.html)


#### WASC Id: 9

#### Source ID: 3

### [ Sec-Fetch-Site Header is Missing ](https://www.zaproxy.org/docs/alerts/90005/)



##### Informational (High)

### Description

Specifies the relationship between request initiator's origin and target's origin.

* URL: http://host.docker.internal:8000/calc%3Fexpr=1+1
  * Node Name: `http://host.docker.internal:8000/calc (expr)`
  * Method: `GET`
  * Parameter: `Sec-Fetch-Site`
  * Attack: ``
  * Evidence: ``
  * Other Info: ``
* URL: http://host.docker.internal:8000/home
  * Node Name: `http://host.docker.internal:8000/home`
  * Method: `GET`
  * Parameter: `Sec-Fetch-Site`
  * Attack: ``
  * Evidence: ``
  * Other Info: ``
* URL: http://host.docker.internal:8000/ping%3Fhost=127.0.0.1
  * Node Name: `http://host.docker.internal:8000/ping (host)`
  * Method: `GET`
  * Parameter: `Sec-Fetch-Site`
  * Attack: ``
  * Evidence: ``
  * Other Info: ``
* URL: http://host.docker.internal:8000/user%3Fusername=admin
  * Node Name: `http://host.docker.internal:8000/user (username)`
  * Method: `GET`
  * Parameter: `Sec-Fetch-Site`
  * Attack: ``
  * Evidence: ``
  * Other Info: ``


Instances: 4

### Solution

Ensure that Sec-Fetch-Site header is included in request headers.

### Reference


* [ https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Sec-Fetch-Site ](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Sec-Fetch-Site)


#### CWE Id: [ 352 ](https://cwe.mitre.org/data/definitions/352.html)


#### WASC Id: 9

#### Source ID: 3

### [ Sec-Fetch-User Header is Missing ](https://www.zaproxy.org/docs/alerts/90005/)



##### Informational (High)

### Description

Specifies if a navigation request was initiated by a user.

* URL: http://host.docker.internal:8000/calc%3Fexpr=1+1
  * Node Name: `http://host.docker.internal:8000/calc (expr)`
  * Method: `GET`
  * Parameter: `Sec-Fetch-User`
  * Attack: ``
  * Evidence: ``
  * Other Info: ``
* URL: http://host.docker.internal:8000/home
  * Node Name: `http://host.docker.internal:8000/home`
  * Method: `GET`
  * Parameter: `Sec-Fetch-User`
  * Attack: ``
  * Evidence: ``
  * Other Info: ``
* URL: http://host.docker.internal:8000/ping%3Fhost=127.0.0.1
  * Node Name: `http://host.docker.internal:8000/ping (host)`
  * Method: `GET`
  * Parameter: `Sec-Fetch-User`
  * Attack: ``
  * Evidence: ``
  * Other Info: ``
* URL: http://host.docker.internal:8000/user%3Fusername=admin
  * Node Name: `http://host.docker.internal:8000/user (username)`
  * Method: `GET`
  * Parameter: `Sec-Fetch-User`
  * Attack: ``
  * Evidence: ``
  * Other Info: ``


Instances: 4

### Solution

Ensure that Sec-Fetch-User header is included in user initiated requests.

### Reference


* [ https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Sec-Fetch-User ](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Sec-Fetch-User)


#### CWE Id: [ 352 ](https://cwe.mitre.org/data/definitions/352.html)


#### WASC Id: 9

#### Source ID: 3

### [ Storable and Cacheable Content ](https://www.zaproxy.org/docs/alerts/10049/)



##### Informational (Medium)

### Description

The response contents are storable by caching components such as proxy servers, and may be retrieved directly from the cache, rather than from the origin server by the caching servers, in response to similar requests from other users. If the response data is sensitive, personal or user-specific, this may result in sensitive information being leaked. In some cases, this may even result in a user gaining complete control of the session of another user, depending on the configuration of the caching components in use in their environment. This is primarily an issue where "shared" caching servers such as "proxy" caches are configured on the local network. This configuration is typically found in corporate or educational environments, for instance.

* URL: http://host.docker.internal:8000/greet%3Fname=world
  * Node Name: `http://host.docker.internal:8000/greet (name)`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: ``
  * Other Info: `In the absence of an explicitly specified caching lifetime directive in the response, a liberal lifetime heuristic of 1 year was assumed. This is permitted by rfc7234.`
* URL: http://host.docker.internal:8000/home
  * Node Name: `http://host.docker.internal:8000/home`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: ``
  * Other Info: `In the absence of an explicitly specified caching lifetime directive in the response, a liberal lifetime heuristic of 1 year was assumed. This is permitted by rfc7234.`
* URL: http://host.docker.internal:8000/ping%3Fhost=127.0.0.1
  * Node Name: `http://host.docker.internal:8000/ping (host)`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: ``
  * Other Info: `In the absence of an explicitly specified caching lifetime directive in the response, a liberal lifetime heuristic of 1 year was assumed. This is permitted by rfc7234.`
* URL: http://host.docker.internal:8000/track%3Fref=site
  * Node Name: `http://host.docker.internal:8000/track (ref)`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: ``
  * Other Info: `In the absence of an explicitly specified caching lifetime directive in the response, a liberal lifetime heuristic of 1 year was assumed. This is permitted by rfc7234.`
* URL: http://host.docker.internal:8000/user%3Fusername=admin
  * Node Name: `http://host.docker.internal:8000/user (username)`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: ``
  * Other Info: `In the absence of an explicitly specified caching lifetime directive in the response, a liberal lifetime heuristic of 1 year was assumed. This is permitted by rfc7234.`

Instances: Systemic


### Solution

Validate that the response does not contain sensitive, personal or user-specific information. If it does, consider the use of the following HTTP response headers, to limit, or prevent the content being stored and retrieved from the cache by another user:
Cache-Control: no-cache, no-store, must-revalidate, private
Pragma: no-cache
Expires: 0
This configuration directs both HTTP 1.0 and HTTP 1.1 compliant caching servers to not store the response, and to not retrieve the response (without validation) from the cache, in response to a similar request.

### Reference


* [ https://datatracker.ietf.org/doc/html/rfc7234 ](https://datatracker.ietf.org/doc/html/rfc7234)
* [ https://datatracker.ietf.org/doc/html/rfc7231 ](https://datatracker.ietf.org/doc/html/rfc7231)
* [ https://www.w3.org/Protocols/rfc2616/rfc2616-sec13.html ](https://www.w3.org/Protocols/rfc2616/rfc2616-sec13.html)


#### CWE Id: [ 524 ](https://cwe.mitre.org/data/definitions/524.html)


#### WASC Id: 13

#### Source ID: 3


