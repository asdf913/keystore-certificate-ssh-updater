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
<img width="460" height="413" alt="image" src="https://github.com/user-attachments/assets/0447846a-4a0e-49af-834d-8b227f84ceb5" />

## Default Key Store Password

<a href="https://docs.oracle.com/en/java/javase/27/docs/specs/man/keytool.html">The keytool Command</a>
<img width="1264" height="34" alt="image" src="https://github.com/user-attachments/assets/669d0d44-50c1-418a-98d1-da54aa2258ae" />

## FileZilla configuration folder
The <b>FileZilla/sitemanager.xml/</b> file under <b>FOLDERID_RoamingAppData</b> folder<br/>
<a href="https://learn.microsoft.com/en-us/windows/win32/shell/knownfolderid">KNOWNFOLDERID (Knownfolders.h) - Win32 apps | Microsoft Learn</a><br/>
<img width="493" height="128" alt="image" src="https://github.com/user-attachments/assets/5500b333-92e1-4f62-ad65-5db945118336" />
