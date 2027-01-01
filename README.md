# keystore-certificate-ssh-updater

## Command

### Single
#### User password Authentication 
<pre>url=https://github.com host=127.0.0.1 port=22 user=user password=password     keytool=/usr/bin/keytool keystore=/etc/ssl/certs/java/cacerts storepass=c******t</pre>
#### Public Key Authentication
<pre>url=https://github.com host=127.0.0.1 port=22 user=user publicKey=publick.ppk keytool=/usr/bin/keytool keystore=/etc/ssl/certs/java/cacerts storepass=c******t</pre>

### Configuration File
<pre>url=https://github.com config=KeystoreCertificateSshUpdater.xml/</pre>

<pre>
&lt;?xml version=&quot;1.0&quot; encoding=&quot;UTF-8&quot;?&gt;
&lt;configs&gt;
	&lt;config host=&quot;127.0.0.1&quot; port=&quot;2222&quot; user=&quot;user&quot; password=&quot;password&quot;
		keytool=&quot;/usr/lib/jvm/jdk-25-oracle-x64/bin/keytool&quot;&gt;
		&lt;keystores&gt;
			&lt;keystore path=&quot;/etc/ssl/certs/java/cacerts&quot; password=&quot;c******t&quot; /&gt;
		&lt;/keystores&gt;
	&lt;/config&gt;
&lt;/configs&gt;
</pre>
<pre>
&lt;?xml version=&quot;1.0&quot; encoding=&quot;UTF-8&quot;?&gt;
&lt;configs&gt;
	&lt;config host=&quot;127.0.0.1&quot; port=&quot;2222&quot; user=&quot;user&quot; publicKey=&quot;publicKey.ppk&quot;
		keytool=&quot;/usr/lib/jvm/jdk-25-oracle-x64/bin/keytool&quot;&gt;
		&lt;keystores&gt;
			&lt;keystore path=&quot;/etc/ssl/certs/java/cacerts&quot; password=&quot;c******t&quot; /&gt;
		&lt;/keystores&gt;
	&lt;/config&gt;
&lt;/configs&gt;
</pre>

## GUI

Double click the jar under <b>Microsoft Windows</b> or <b>Apple MacOS</b>.


### Screen shot

#### Linux
<img width="460" height="446" alt="image" src="https://github.com/user-attachments/assets/273f5239-f1bb-4e10-8d81-44d2c81c0f04" />

### Read System clipboard

The <b>Read System Clipboard</b> button read the system clipboard and then parse the string into a map.
The program map the properties of map into text fields.
<table>
<tbody>
<tr>
<td>
<pre>{
    "host": "127.0.0.1",
    "port": "22",
    "keyStore": "cacerts",
    "url": "http://www.z.cn"
}</pre>
</td><td>
<table>
<tbody>
<tr><th>Property</th><th>Text&nbsp;Field</th></tr>
<tr><td>host</td><td>Host</td></tr>
<tr><td>port</td><td>Port</td></tr>
<tr><td>keyStore</td><td>Key&nbsp;Store&nbsp;Path</td></tr>
<tr><td>url</td><td>URL</td></tr>
</tbody>
</table>
</td>
</tr>
<tr>
<td><img width="495" height="215" alt="image" src="https://github.com/user-attachments/assets/7633f5a5-26c0-4cfc-8dd4-a5f704bfdf25" /></td>
<td><img width="460" height="446" alt="image" src="https://github.com/user-attachments/assets/6a7ed685-9e5d-41a9-9378-e60e3223ad7b" /></td>
</tr>
</tbody>
</table>

## Default Key Store Password

<a href="https://docs.oracle.com/en/java/javase/27/docs/specs/man/keytool.html">The keytool Command</a>
<img width="1264" height="34" alt="image" src="https://github.com/user-attachments/assets/669d0d44-50c1-418a-98d1-da54aa2258ae" />

## FileZilla configuration folder
The <b>FileZilla/sitemanager.xml</b> file under <b>FOLDERID_RoamingAppData</b> folder<br/>
<a href="https://learn.microsoft.com/en-us/windows/win32/shell/knownfolderid">KNOWNFOLDERID (Knownfolders.h) - Win32 apps | Microsoft Learn</a><br/>
<img width="493" height="128" alt="image" src="https://github.com/user-attachments/assets/5500b333-92e1-4f62-ad65-5db945118336" />
