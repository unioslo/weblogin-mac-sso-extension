/* Copyright 2025 University of Oslo, Norway
 # This file is part of the Weblogin SSO Extension codebase.
 #
 # The Weblogin SSO Extension is free software; you can redistribute
 # it and/or modify it under the terms of the GNU General Public License
 # as published by the Free Software Foundation;
 # either version 2 of the License, or (at your option) any later version.
 #
 # This software is distributed in the hope that it will be useful,
 # but WITHOUT ANY WARRANTY; without even the implied warranty of
 # MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 # General Public License for more details.
 #
 # You should have received a copy of the GNU General Public License
 # along with this extension; if not, write to the Free Software Foundation,
 # Inc., 59 Temple Place, Suite 330, Boston, MA 02111-1307, USA.
*/

//
//  AuthenticationViewController.swift
//  ssoe
//
//  Created by Francis Augusto Medeiros-Logeay on 22/10/2025.
//

import Cocoa
import AuthenticationServices
import WebKit
import OSLog
import CryptoKit
import LocalAuthentication


private let kService = "Weblogin SSO Session Cache"
// App group comes from Info.plist (build setting APP_GROUP_ID) so forks can rebrand without code changes.
let appGroupID = Bundle.main.object(forInfoDictionaryKey: "AppGroupID") as? String ?? "group.no.uio.weblogin"
let logger = Logger(subsystem: Bundle.main.bundleIdentifier ?? "no.uio.WebloginSSO", category: "general")

class AuthenticationViewController: NSViewController, WKNavigationDelegate   {

    
      
        var overlayView: NSView!
        var spinner: NSProgressIndicator!
        var overlayLabel: NSTextField!

        var url:URL?
        var authorizationRequest: ASAuthorizationProviderExtensionAuthorizationRequest?
        var kCallbackURLString = ""
        var saml = false
        // Define the IDP root (the url of the Keycloak instance)
        var referer = ""
        var is_post : Bool = false
        var post_done : Bool = false
        var postHeaders: [String:String] = [:]
        var idpLog = 0
        private var firstResponseChecked = false
        private var showedInteractiveLogin = false
        var timer: Timer?
        var hiddenHeightConstraint: NSLayoutConstraint?
        var showingHeightConstraint: NSLayoutConstraint?
        var isDeviceRegistrationFlow: Bool = false
        var isMainViewHidden: Bool = false {
            didSet {
            view.isHidden = isMainViewHidden
            hiddenHeightConstraint?.isActive = isMainViewHidden
            showingHeightConstraint?.isActive = !isMainViewHidden
            // Don't forget to call layoutIfNeeded() when you messing with the constraints
                view.layer?.setNeedsLayout()
                }
            }
        var signedTokenToSend: String?
        var baseURL = ""
        var loginManager: ASAuthorizationProviderExtensionLoginManager?
        var mdmConfig: (baseURL: String, issuer: String, clientID: String, audience: String)?
        var isRequiredAction: Bool = false
        var postSaml:Bool = false
        var registrationWebView: WKWebView?
        var authSession: ASWebAuthenticationSession?
        var reauthChallenge = ""
        var cachedJWKS: (keys: [[String: Any]], fetchedAt: Date)?
        weak var authViewController: AuthenticationViewController?


    
       @IBOutlet weak var webView: WKWebView!
       @IBOutlet weak var cancelButton: NSButton!

       @IBAction func cancelButtonPressed(_ sender: Any) {
           if (isDeviceRegistrationFlow){
               RegistrationState.shared.registrationCompletion?(.failed)
               RegistrationState.shared.clear()
               
           }
           self.authorizationRequest?.doNotHandle()
       }
    


    override func viewDidLoad(){
        super.viewDidLoad()
       // loadMDMConfig()
        
        

  
        
        logger.log("webloginlog: viewDidLoad")
      //  guard let baseURL = self.mdmConfig?.baseURL else {
      //      return
      //  }

                
        
       // self.baseURL = baseURL
        // Overlay config
        
        
            // Create overlay
            overlayView = NSView()
            overlayView.wantsLayer = true
            overlayView.layer?.backgroundColor = NSColor(calibratedWhite: 0, alpha: 0.75).cgColor
            overlayView.isHidden = true
            overlayView.translatesAutoresizingMaskIntoConstraints = false
            view.addSubview(overlayView)

            // Pin overlay to edges
            NSLayoutConstraint.activate([
                overlayView.leadingAnchor.constraint(equalTo: view.leadingAnchor),
                overlayView.trailingAnchor.constraint(equalTo: view.trailingAnchor),
                overlayView.topAnchor.constraint(equalTo: view.topAnchor),
                overlayView.bottomAnchor.constraint(equalTo: view.bottomAnchor)
            ])

            // Add spinner
            spinner = NSProgressIndicator()
            spinner.style = .spinning
            spinner.controlSize = .large
            spinner.isIndeterminate = true
            spinner.startAnimation(nil)
            spinner.appearance = NSAppearance(named: .darkAqua) ?? NSAppearance()
            spinner.translatesAutoresizingMaskIntoConstraints = false
            overlayView.addSubview(spinner)

            // Add “Processing…” label
            overlayLabel = NSTextField(labelWithString: "Registering...")
            overlayLabel.font = NSFont.systemFont(ofSize: 16, weight: .semibold)
            overlayLabel.textColor = NSColor.white
            overlayLabel.alignment = .center
            overlayLabel.translatesAutoresizingMaskIntoConstraints = false
            overlayView.addSubview(overlayLabel)

            // Center spinner + label
            NSLayoutConstraint.activate([
                spinner.centerXAnchor.constraint(equalTo: overlayView.centerXAnchor),
                spinner.centerYAnchor.constraint(equalTo: overlayView.centerYAnchor, constant: -10),

                overlayLabel.topAnchor.constraint(equalTo: spinner.bottomAnchor, constant: 8),
                overlayLabel.centerXAnchor.constraint(equalTo: overlayView.centerXAnchor)
            ])

        webView.navigationDelegate=self
        webView.configuration.allowsInlinePredictions = true
        webView.isInspectable = true
        webView.pageZoom = 0.8



        
    }
    override func viewDidAppear() {
        _ = self.view
       


        
        if (!RegistrationState.shared.isRegistrationInProgress){
            logger.info("webloginlog: viewDidAppear called.")


            }
            isMainViewHidden = true
            view.isHidden = true
            // view.window?.setContentSize(NSMakeSize(820, 600))

        // During registration the web login runs in ASWebAuthenticationSession
        // (its own window), so this view controller's window has no content and
        // would otherwise show as an empty square. Keep the window as a valid
        // presentation anchor but make it invisible to the user.
        if RegistrationState.shared.isRegistrationInProgress {
            view.window?.alphaValue = 0.0
            view.window?.isOpaque = false
            view.window?.hasShadow = false
        }
    }

    override var nibName: NSNib.Name? {
        return NSNib.Name("AuthenticationViewController")
        }
}


extension AuthenticationViewController: ASAuthorizationProviderExtensionAuthorizationRequestHandler {
    
   
            
    public func beginAuthorization(with request: ASAuthorizationProviderExtensionAuthorizationRequest) {
        destroyRegistrationWebView()
        self.authorizationRequest = request
        self.firstResponseChecked = false
        self.showedInteractiveLogin = false
        self.loginManager = request.loginManager

        logger.log("webloginlog: Received an authentication request from: \(request.callerBundleIdentifier)")
        
        logger.log("webloginlog: Is a registration in Progress? \(RegistrationState.shared.isRegistrationInProgress)")
        
        if RegistrationState.shared.isRegistrationInProgress {
            logger.log("webloginlog: Registration in progress. Don't display the webview")
            authorizationRequest?.doNotHandle()
            return
            
        }
        // Load ExtensionData early
        guard let tempLoginManager = request.loginManager else {
            logger.error("webloginlog: No loginManager in authorization request")
            authorizationRequest?.doNotHandle()
            return
        }

        let extensionData = tempLoginManager.extensionData
        guard let baseURLString = extensionData["BaseURL"] as? String else {
            logger.error("webloginlog: BaseURL not found in ExtensionData during authorization")
            authorizationRequest?.complete(error: ASAuthorizationError(.canceled))
            return
        }

        self.baseURL = baseURLString
        loadMDMConfig(loginManager: tempLoginManager)

        // webView is a weak IBOutlet, so it is still nil if the authorization
        // request arrives before anything asked for our view. Decline the
        // request instead of trapping on the outlet. Do not load the view here:
        // creating our (invisible) window early makes it compete for key window
        // status with the login browser, which then swallows the first click.
        guard webView != nil else {
            logger.error("webloginlog: webView is not available, cannot handle authorization")
            authorizationRequest?.doNotHandle()
            return
        }

        // A handler left over from an abandoned request would make add() raise.
        webView.configuration.userContentController.removeAllScriptMessageHandlers()
        webView.configuration.userContentController.add(self, name: "pssoStepUp")

        let sharedDefaults = UserDefaults(suiteName: appGroupID)
        // MDM decides whether the user may switch SSO off. Absent key = allowed (old behaviour).
        // Mirrored into the app group so the host app can grey out its switch.
        let allowUserSkipSSO = extensionData["AllowUserSkipSSO"] as? Bool ?? true
        sharedDefaults?.set(allowUserSkipSSO, forKey: "allow_user_skip_sso")
        let disableSSO = allowUserSkipSSO && (sharedDefaults?.bool(forKey: "disable_sso") ?? false)
        let deviceRegistered = request.loginManager?.isDeviceRegistered ?? false && request.loginManager?.isUserRegistered ?? false
        let userRegistered = request.loginManager?.isUserRegistered ?? false && request.loginManager?.isUserRegistered ?? false
        
        logger.log("webloginlog: is sso disabled? \(disableSSO)")
        logger.log("webloginlog: is device and user registered? \(userRegistered && deviceRegistered)")

        if disableSSO  {
            logger.log("webloginlog: SSO is disabled or the device is not registered. Won't display browser.")
            webView.configuration.userContentController.removeAllScriptMessageHandlers()
            authorizationRequest?.doNotHandle()
            return
        }

        guard let baseURL = URL(string: baseURLString) else {
            logger.error("webloginlog: Invalid BaseURL format")
            authorizationRequest?.complete(error: ASAuthorizationError(.canceled))
            return
        }
        let authorizationURLs = [ "\(baseURL)/protocol/openid-connect/auth", "\(baseURL)/protocol/saml"]
        
        var startAuthorization = false
      
        for authorizationURL in authorizationURLs {
            
            logger.info("webloginlog: checking authorization url: \(authorizationURL)")
            if request.url.absoluteURL.absoluteString.starts(with: authorizationURL) {
                logger.info("webloginlog: beginning authorization url: \(authorizationURL)")
                
                /*
                if let components = URLComponents(url: request.url.absoluteURL, resolvingAgainstBaseURL: false),
                   let kc_action = components.queryItems?.first(where: { $0.name == "kc_action" })?.value {
                    logger.log("webloginlog: has kc_action: \(kc_action). Skipping auth.")
                    break
                    
                }
                 */
                 
                 
                startAuthorization = true
                
                
                
                self.isDeviceRegistrationFlow = false
                break
            }
            
        }
        
        if (!startAuthorization) {
            
            webView.configuration.userContentController.removeAllScriptMessageHandlers()
            authorizationRequest?.doNotHandle()
            return
        }
        
        let loginManager = request.loginManager
        self.loginManager = loginManager
        if let loginManager {
            updateConfiguration(loginManager: loginManager)
        }
       
        let tokens = loginManager?.ssoTokens
        if let tokens = request.loginManager?.ssoTokens {
            logger.log( "webloginlog: There are SSO Tokens. Using them.")
            insertPssoTokens(request: request, tokens: tokens)
        }else {
            logger.log("webloginlog: There are no SSO Tokens. Trying to retrieve them.")
            loginManager?.userNeedsReauthentication{ error in

               
                if let error {
                    logger.error("webloginlog: Error: \(error.localizedDescription)")
                    self.webView.configuration.userContentController.removeAllScriptMessageHandlers()
                    
                
                
                    self.authorizationRequest?.doNotHandle()


                }
                else{
                    let tokens  = self.loginManager?.ssoTokens
                    logger.log("webloginlog: Got tokens.")
                    self.insertPssoTokens(request: request, tokens: tokens)
                }
            }
            
        }
        
       
    }
    
    

        
    
    
    
    func webView(_ webView: WKWebView, decidePolicyFor navigationAction: WKNavigationAction, decisionHandler: @escaping (WKNavigationActionPolicy) -> Void) {
        guard  let webViewURL = navigationAction.request.url else {
            decisionHandler(.allow)
            return
        }
     

       
        guard let request = navigationAction.request as? NSMutableURLRequest, let url = url else {
            decisionHandler(.allow)
            return
            
        }
        
        
        //if showedInteractiveLogin { self.view.isHidden = false }
    
        // Here we handle SAML authentication
        // The difference is that there's no callback, so we detect
        // the referer. When the IDP returns to the referer
        // and a POST is done, here's the SAML request being posted.
        if (self.saml){
            logger.debug( "webloginlog: Handling SAML request")
            // POST checks
            var containsSAMLResponse: Bool = false
            var httpBody: String? = ""
            if let httpBodyData = request.httpBody {
                httpBody = String(data: httpBodyData, encoding: .utf8)
            
                containsSAMLResponse = httpBody!.contains("SAMLResponse")
                logger.debug("webloginlog: Contains SAML Response: \(containsSAMLResponse)")

            }
            
            
        
         
            
            // Redirect checks
            let idpURL = url.absoluteString.starts(with: baseURL)
            let components = URLComponents(url: webViewURL, resolvingAgainstBaseURL: false)
            let samlResponse =  components?.queryItems?.first(where: { $0.name == "SAMLResponse" })?.value
            
            // REDIRECT
            if idpURL == true && samlResponse != nil {
                logger.debug("webloginlog: This is a SAML Redirect flow.")
                decisionHandler(.cancel)
                webView.configuration.websiteDataStore.httpCookieStore.getAllCookies { cookies in
                    self.postHeaders = [
                        "Location": webViewURL.absoluteString,
                        "Set-Cookie": self.combineCookies(cookies: cookies),
                        "Content-Type": "text/html; charset=utf-8"
                    ]
                    let httpVersion = "HTTP/1.1"
                    if let response = HTTPURLResponse(url: url, statusCode: 303, httpVersion: httpVersion, headerFields: self.postHeaders) {
                        webView.configuration.userContentController.removeAllScriptMessageHandlers()
                        self.authorizationRequest?.complete(httpResponse: response, httpBody: nil)
                        return
                        
                        
                    }
                }
                return
            }
            let httpMethod = request.httpMethod
            logger.debug("webloginlog: HttpMethod: \(httpMethod)")
       
            
            // POST
            if (request.httpMethod == "POST" && idpURL == true && containsSAMLResponse == true ){
                    
                        is_post = true
                        decisionHandler(.cancel)
                        var html = """
                                <html>
                                <body onload="document.forms[0].submit()">
                                <form action="\(webViewURL.absoluteString)" method="post">

                                """
                        let saml_response = httpBody!.split(separator: "&")
                        
                        for param in saml_response {
                            let key_value = param.split(separator: "=",maxSplits: 1)
                            let paramName = String(key_value[0])
                            // split() omits empty subsequences, so a valueless field
                            // ("RelayState=") yields a 1-element array. Indexing [1]
                            // blindly would trap and take the appex down mid-login.
                            let rawValue = key_value.count > 1 ? String(key_value[1]) : ""
                            // TO REVERT: delete the two lines below and uncomment this one.
                            // let decoded = rawValue.removingPercentEncoding ?? rawValue
                            //
                            // x-www-form-urlencoded encodes space as "+" and a literal plus as
                            // "%2B". The line above never undid the "+", so a value containing a
                            // space came back with a literal "+" in it. Order matters: undo "+"
                            // BEFORE percent-decoding, or "%2B" turns into "+" and then gets
                            // wrongly eaten as a space. Note the ?? fallback is "unplussed", not
                            // "rawValue" - falling back to rawValue would silently drop step one.
                            //
                            // This is a no-op for any value with no literal "+" in it, which is
                            // why the old line was fine in nine months of production: SAMLResponse
                            // is base64 and WebKit escapes its "+" as "%2B", and RelayState is
                            // normally an opaque token with no spaces. Only a value that really
                            // does contain a space behaves differently now.
                            let unplussed = rawValue.replacingOccurrences(of: "+", with: " ")
                            let decoded = unplussed.removingPercentEncoding ?? unplussed
                            let escaped = htmlEscape(decoded)
                            let line = "<input type=\"hidden\" name=\"\(paramName)\" value=\"\(escaped)\">"
                            html += line
                        }
                        let theForm = html + """
                                    
                                    </form>
                                    </body>
                                    </html>
                            """
                
                        webView.configuration.websiteDataStore.httpCookieStore.getAllCookies { cookies in
                            self.postHeaders = [
                                   // "Location": webViewURL.absoluteString,
                                    "Set-Cookie": self.combineCookies(cookies: cookies),
                                    "Content-Type": "text/html; charset=utf-8"
                                ]
                              let httpVersion = "HTTP/1.1"
                            if let response = HTTPURLResponse(url: url, statusCode: 200, httpVersion: httpVersion, headerFields: self.postHeaders) {
                                
                                let data = theForm.data(using: .utf8)
                                webView.configuration.userContentController.removeAllScriptMessageHandlers()
                                self.authorizationRequest?.complete(httpResponse: response, httpBody: data)
                                return
                                
                                
                            }
                                
                            }
                        return
                    }
                    decisionHandler(.allow)
                    return
                }
                else {
                    logger.debug("webloginlog: Not a SAML request. ")
                }
        
        
       // let components = URLComponents(url: webViewURL, resolvingAgainstBaseURL: false)
    //    let code =  components?.queryItems?.first(where: { $0.name == "code" })?.value
        /*
        var callbackIsIdpInternalClient = false
        if webViewURL.absoluteString.starts(with: self.baseURL) && self.saml == false && kCallbackURLString.starts(with: baseURL) {
            callbackIsIdpInternalClient = true
            
        }
         */
        
        
        // needs fixing
        if webViewURL.absoluteString.starts(with: kCallbackURLString) {
       
            logger.debug("webloginlog: Intercepted redirect to callback. Send it to the browser." )

            // Stop navigation
            if (self.saml == true){
                decisionHandler(.allow)
                return
            }
            
            decisionHandler(.cancel)
           
            
     
            
            // response_mode=form_post detection.
            //
            // With the default response_mode=query the IdP 302s to redirect_uri with ?code=...,
            // so echoing that URL back to the browser as a Location header is enough (sendRedirect
            // below). That is the path every OIDC client we had seen until now takes.
            //
            // With response_mode=form_post the IdP instead returns a 200 HTML page holding an
            // auto-submitting form whose hidden inputs carry code/state/session_state. The form
            // action is the bare redirect_uri with NO query string, and this navigation is a POST.
            // Echoing that URL back as a 302 turns it into a parameterless GET and silently drops
            // the authorization code, so the relying party blows up (ASP.NET Core reports
            // "Correlation failed" / no code). Hit by dialog.uio.no, whose BFF federates through
            // Acos IdentityServer, which requests response_mode=form_post from Keycloak.
            let isFormPost = navigationAction.request.httpMethod?.uppercased() == "POST"
            logger.debug("webloginlog: Callback navigation method: \(navigationAction.request.httpMethod ?? "nil"), form_post: \(isFormPost)")

            // Extract cookies
            webView.configuration.websiteDataStore.httpCookieStore.getAllCookies { cookies in

                let cookieHeader = self.combineCookies(cookies: cookies)

                // Unchanged original behaviour: tell the browser to follow the callback URL itself.
                let sendRedirect = {
                    let headers: [String:String]  = [
                        "Location": webViewURL.absoluteString,
                        "Set-Cookie": cookieHeader
                    ]

                    if let response = HTTPURLResponse(url: url, statusCode: 302, httpVersion: nil, headerFields: headers) {

                        logger.debug("webloginlog: Sending redirect response to browser from intercepted url.")
                        webView.configuration.userContentController.removeAllScriptMessageHandlers()
                        self.authorizationRequest?.complete(httpResponse: response, httpBody: nil)

                    } else {
                        logger.error("webloginlog: Failed to construct HTTPURLResponse for oidc.")
                    }
                }

                guard isFormPost else {
                    sendRedirect()
                    return
                }

                // Hand the browser the IdP's own auto-submitting form page verbatim, so Safari
                // performs the POST itself - in its own cookie jar, with the body intact.
                //
                // We read the page out of the DOM rather than navigationAction.request.httpBody
                // because WKWebView does not expose the body of a form submission to the
                // navigation delegate (it is nil there). Cancelling the navigation above leaves
                // the IdP's form page as the current document, so outerHTML is exactly it.
                webView.evaluateJavaScript("document.documentElement.outerHTML") { result, error in
                    guard let html = result as? String, let body = html.data(using: .utf8) else {
                        logger.error("webloginlog: form_post: could not read the IdP form from the DOM: \(String(describing: error)). Falling back to a redirect, which will drop the code.")
                        sendRedirect()
                        return
                    }

                    let headers: [String:String] = [
                        "Content-Type": "text/html; charset=utf-8",
                        "Set-Cookie": cookieHeader
                    ]

                    if let response = HTTPURLResponse(url: url, statusCode: 200, httpVersion: "HTTP/1.1", headerFields: headers) {
                        logger.debug("webloginlog: form_post: returning the IdP auto-post form to the browser so it submits the code itself.")
                        webView.configuration.userContentController.removeAllScriptMessageHandlers()
                        self.authorizationRequest?.complete(httpResponse: response, httpBody: body)
                    } else {
                        logger.error("webloginlog: Failed to construct HTTPURLResponse for the form_post page.")
                        sendRedirect()
                    }
                }
            }

            return
        }

        // Allow other navigation
        decisionHandler(.allow)
    }

    

    
    public func webView(_ webView: WKWebView, didReceiveServerRedirectForProvisionalNavigation navigation: WKNavigation!) {
        guard  let url = url, let webViewURL = webView.url else {
            return
        }
    
        
        if let redirectURL = webViewURL.baseURL?.absoluteString {
            logger.log("webloginlog: Entering redirection to url starting with: \(redirectURL)")
        }

        if (RegistrationState.shared.isRegistrationInProgress){
            
            return
        }
 
        
       
      
        /*
        var callbackIsIdpInternalClient = false
        if webViewURL.absoluteString.starts(with: self.baseURL) && self.saml == false && kCallbackURLString.starts(with: baseURL) {
            callbackIsIdpInternalClient = true
            
        }
        */
        
        
        if (webViewURL.absoluteString.starts(with: (kCallbackURLString)) ) {
            webView.configuration.websiteDataStore.httpCookieStore.getAllCookies({ cookies in
               
                
                let headers: [String:String] = [
                    "Location": webViewURL.absoluteString,
                    "Set-Cookie": self.combineCookies(cookies: cookies)
                ]
                 
                
                
                    // webView.configuration.websiteDataStore.
              // let headers: [String:String] = [:]
             
               
         //       self.storeCookies(cookies)
                
                
                    
                    
                
                if webViewURL.absoluteString.starts(with: self.baseURL) && self.saml == true {
                    logger.log("webloginlog: redirecting to the idp. continue on the webview.")
                    return
                }
                
                    if let response = HTTPURLResponse.init(url: url, statusCode: 302, httpVersion: nil, headerFields: headers) {
                        webView.configuration.userContentController.removeAllScriptMessageHandlers()
                        self.authorizationRequest?.complete(httpResponse: response, httpBody: nil)
                    }else {
                        logger.error("webloginlog: Failed to construct HTTPURLResponse.")
                    }
                
            })
           
        }else {
            logger.log("webloginlog: not the callback redirection. continue")
        }
        
        
    
    }
    
    
    func webView(_ webView: WKWebView, didFinish navigation: WKNavigation!) {

        if (RegistrationState.shared.isRegistrationInProgress){
            return
        }
      

        
        guard   let webViewURL = webView.url else {
            logger.error("webloginlog: I don't have an url, or the webview doesn't have one")
            return
        }
        
  

        let isRequiredAction = webViewURL.absoluteString.starts(with: baseURL) && webView.url?.relativePath.contains("/login-actions") == true
        logger.log("webloginlog: this is a required action: \(isRequiredAction)")
            
        // Run a minimal DOM probe for a visible password input
        
        if webView.url?.relativePath.contains("/login-actions/required-action") == true {
            self.isRequiredAction = true
        }
        logger.log("webloginlog: this is a required action: \(isRequiredAction)")

        
        
        
            // Run a minimal DOM probe for a visible password input
        let js = """
        (function() {
            return {
                hasPasswordField: !!document.querySelector('input[type="password"]'),
                hasReauthenticate: !!document.querySelector('#reauthenticate')
            };
        })();
        """
            
        webView.evaluateJavaScript(js) { [weak self] result, error in
            guard let self = self else { return }
            if let error = error {
                logger.error("webloginlog: First-response JS probe error: \(error.localizedDescription)")
                return
            }
            
            if let dict = result as? [String: Any] {
                
                
                let hasPasswordField = dict["hasPasswordField"] as? Bool ?? false
                let hasReauthenticate = dict["hasReauthenticate"] as? Bool ?? false
                
                
                if hasReauthenticate == true {
                    return;
                }
                
                logger.debug("webloginlog: the form has a password field: \(hasPasswordField)")
                
                logger.debug("webloginlog: is post \(self.is_post)")
                if ((self.saml == false && hasPasswordField == true) || (self.saml == true && is_post != true && hasPasswordField == true) || (isRequiredAction == true && is_post != true)) &&  !self.postSaml {
                    
                    self.postSaml = false
                    // DispatchQueue.main.async {
                    if let win = self.view.window {
                        win.makeKeyAndOrderFront(nil)
                        // set desired content size if needed
                        win.setContentSize(NSMakeSize(700, 560))
                    }
                    self.view.window?.makeKeyAndOrderFront(nil)
                    self.view.window?.setContentSize(NSMakeSize(700,560))
                    self.hideProcessingOverlay()
                    self.isMainViewHidden = false
                    // Don't forget to call layoutIfNeeded() when you messing with the constraints
                    // self.cancelButton.isHidden = false
                    self.view.alphaValue = 1.0
                    self.view.window?.isOpaque = true
                    self.view.needsLayout = true
                    self.webView.isHidden = false
                    // Force redraw
                    self.view.displayIfNeeded()
                    self.view.isHidden = false
                    self.view.layoutSubtreeIfNeeded()
                    //      }



                    logger.log("webloginlog: Detected interactive login on first response. Showing UI immediately.")
                } else {
                    showWindowIfDelay()
                    logger.log("webloginlog: No password field on first response; keeping UI hidden for SSO.")
                }
            }
            
        }
       // }
        
        
        
    }
    
    
    fileprivate func combineCookies(cookies: [HTTPCookie]) -> String {
        let dateFormatter = ISO8601DateFormatter.init()
        var cookiesStrings = [String]()
        for cookie in cookies {
            var cookieString = [String]()
            cookieString.append("\(cookie.name)=\(cookie.value)")
            cookieString.append("domain=\(cookie.domain)")
            cookieString.append("path=\(cookie.path)")
            if let expires = cookie.expiresDate {
                cookieString.append("expires=\(dateFormatter.string(from: expires))")
            }
            if cookie.isSecure {
                cookieString.append("secure")
            }
            if cookie.isHTTPOnly {
                cookieString.append("httponly")
            }
            if let sameSite = cookie.sameSitePolicy {
                cookieString.append("SameSite=\(sameSite.rawValue)")
            }
            cookiesStrings.append(cookieString.joined(separator: "; "))
        }
        return cookiesStrings.joined(separator: ", ")
    }
    
    func storeCookies(_ cookies: [HTTPCookie] ) {
        if let data = try? NSKeyedArchiver.archivedData(withRootObject: cookies, requiringSecureCoding: false) {
            
            
            let attributes = [kSecClass: kSecClassGenericPassword,
                        kSecAttrService: kService,
          kSecUseDataProtectionKeychain: false,
                          kSecValueData: data] as [String: Any]
            _ = SecItemDelete(attributes as CFDictionary)
            let _ = SecItemAdd(attributes as CFDictionary, nil)
        }
    }
    
    
    
    
    @discardableResult func getCookies() -> [HTTPCookie]? {
        let attributes = [kSecClass: kSecClassGenericPassword,
                    kSecAttrService: kService,
               kSecReturnAttributes: true,
      kSecUseDataProtectionKeychain: false,
                     kSecReturnData: true] as [String: Any]
        var item: CFTypeRef?
        if  SecItemCopyMatching(attributes as CFDictionary, &item) == 0 {
            if let result = item as? [String:AnyObject],
               let cookiesRaw = result["v_Data"] as? Data,
               let cookies = try? NSKeyedUnarchiver.unarchiveTopLevelObjectWithData(cookiesRaw) as? [HTTPCookie] {
                if cookies.count == 0 {
                    return nil
                } else {
                    return cookies
                }
            }
        }
        return nil
    }
    func showWindowIfDelay() {
        self.timer = Timer.scheduledTimer(withTimeInterval: 5.0, repeats: false) { timer in
            logger.debug("webloginlog: more than 5 seconds without SSO - we make the web browser visible.")// Perform actions here
            self.isMainViewHidden = false
            if let win = self.view.window {
                       win.makeKeyAndOrderFront(nil)
                       // set desired content size if needed
                       win.setContentSize(NSMakeSize(700, 560))
                   }
          
            self.isMainViewHidden = false
                    // Don't forget to call layoutIfNeeded() when you messing with the constraints
           // self.cancelButton.isHidden = false
            self.view.alphaValue = 1.0
            self.view.window?.isOpaque = true
            
            self.view.needsLayout = true
               self.view.layoutSubtreeIfNeeded()
          
               // Force redraw
               self.view.displayIfNeeded()

        }
       }
    
    
}

extension AuthenticationViewController: ASAuthorizationProviderExtensionRegistrationHandler {
    
    func configuration(loginManager: ASAuthorizationProviderExtensionLoginManager) -> ASAuthorizationProviderExtensionLoginConfiguration {
        
        logger.debug("webloginlog: getting configuration")

        let extensionData = loginManager.extensionData
        
        let clientID = extensionData["ClientID"] as? String ?? "fallback-client"
        let baseURL  = extensionData["BaseURL"] as? String ?? "fallback-baseURL"
        let issuer = extensionData["Issuer"] as? String ?? "fallback-issuer"
        let audience = extensionData["Audience"] as? String ?? "fallback-audience"
        let useRefreshToken = extensionData["UseRefreshToken"] as? Bool ?? false
        
        let tokenEndpointURL = URL(string: baseURL+"/psso/token")!
        let jwksEndpointURL = URL(string: baseURL+"/protocol/openid-connect/certs")!
        let authEndpointURL = URL(string: baseURL+"/psso/authurl")!
        
        
        
      
        logger.debug("webloginlog: auth endpoint is \(authEndpointURL)")
        
        let config = ASAuthorizationProviderExtensionLoginConfiguration(
            clientID: clientID,
            issuer: issuer,
            tokenEndpointURL: tokenEndpointURL,
            jwksEndpointURL: jwksEndpointURL,
            audience: audience,
            
        )
        
        if let nonceEndpointURL = URL(string: baseURL+"/psso/nonce") {
            config.nonceEndpointURL = nonceEndpointURL
        }
        
        if useRefreshToken {
            config.refreshEndpointURL = tokenEndpointURL
        }
        config.keyEndpointURL = tokenEndpointURL
        config.nonceResponseKeypath = "nonce"
        config.groupResponseClaimName = extensionData["GroupResponseClaimName"] as? String ??  "groups"
        if let groupRequestClaimName = extensionData["GroupRequestClaimName"] as? String {
            
            config.groupRequestClaimName = groupRequestClaimName
        }


    
        config.audience = audience
    
        if #available(macOS 27.2, *){
            if let serverNonceExpirationTime = extensionData["ServerNonceExpirationTime"] as? NSNumber {
                config.serverNonceExpirationTime = serverNonceExpirationTime
                config.customNonceRequestValues = [URLQueryItem(name: "ttl", value: serverNonceExpirationTime.stringValue)]
            } else{
                config.serverNonceExpirationTime = 120
            }
        }
        
        if #available(macOS 27.0, *) {
            
            
            config.includePlatformSSOAuthorizationScopes = extensionData["includePlatformSSOAuthorizationScopes"] as? Bool ?? false
            logger.log("webloginlog: includePlatformSSOAuthorizationScopes: \(config.includePlatformSSOAuthorizationScopes)")
            config.federationType = .dynamicOpenID
            config.federationUserPreauthenticationURL = authEndpointURL
            config.authorizationURLKeypath = "authorizationURL"

        }
        
        // Kerberos configuration
        let tgtMapping = ASAuthorizationProviderExtensionKerberosMapping()
        tgtMapping.ticketKeyPath            = "login_tgt"
        tgtMapping.clientNameKeyName        = "clientName"
        tgtMapping.realmKeyName             = "realm"
        tgtMapping.serviceNameKeyName       = "serviceName"
        tgtMapping.encryptionKeyTypeKeyName = "encryptionKeyType"
        tgtMapping.sessionKeyKeyName        = "sessionKey"
        tgtMapping.messageBufferKeyName     = "messageBuffer"

        config.kerberosTicketMappings = [tgtMapping]
        
        
        return config
    }
    
    func beginUserRegistration(
        loginManager: ASAuthorizationProviderExtensionLoginManager,
        userName: String?,
        method authenticationMethod: ASAuthorizationProviderExtensionAuthenticationMethod,
        options: ASAuthorizationProviderExtensionRequestOptions = [],
        completion: @escaping (ASAuthorizationProviderExtensionRegistrationResult) -> Void
    ){

        logger.log("webloginlog: Beginning user registration")
        // Set self.loginManager early so getNonceFromIdp can use it if needed
        self.loginManager = loginManager
        
        RegistrationState.shared.loginManager = loginManager
        RegistrationState.shared.registrationCompletion = completion
        RegistrationState.shared.isRegistrationInProgress = true
        RegistrationState.shared.registrationType = "user"
        let token = RegistrationState.shared.accessToken
        
        
        
        if !options.contains(.userInteractionEnabled) && options.contains(.setupAssistant), let silentRegistration = loginManager.extensionData["SilentUserRegistrationDuringSetupAssistant"], silentRegistration as? Bool == true, let refresh_token = loginManager.ssoTokens?["refresh_token"] as? String {
            logger.log("webloginlog: Attempting user registration during setup assistant")
            //persistLog("webloginlog: Attempting user registration during setup assistant")
             self.doSilentUserRegistration(refresh_token: refresh_token, loginManager: loginManager)
            
             //return
             
         } else if !options.contains(.userInteractionEnabled){
            logger.log("webloginlog: User interaction enabled. Aborting.")
            RegistrationState.shared.isRegistrationInProgress = false
            completion(.userInterfaceRequired)
            return
            
         } else {
             
             logger.debug("webloginlog: is device registered? \(loginManager.isDeviceRegistered)")
             logger.info("webloginlog: Starting user registration")
             
             
             
             if token != nil {
                 logger.log("webloginlog: user has token. Proceeding to user registration")
                 registerUser(accessToken: token!)
                 
             }else {
                 
                 
                 loginManager.presentRegistrationViewController{
                     error in
                     if let error = error {
                         logger.error("webloginlog: \(error)")
                         RegistrationState.shared.isRegistrationInProgress = false
                         completion(.failed)
                         return
                         
                     }
                     
                     self.idpLogin(isSetupAssistant: options.contains(.setupAssistant),loginManager: loginManager)
                     
                 }
             }
         }
        
    }
    
    
    func beginDeviceRegistration(loginManager:
                                 ASAuthorizationProviderExtensionLoginManager, options:
                                 ASAuthorizationProviderExtensionRequestOptions = [],
                                 completion: @escaping
                                 (ASAuthorizationProviderExtensionRegistrationResult) ->
                                 Void) {
        logger.debug("webloginlog: beginDeviceRegistration")
        self.loginManager = loginManager
        loadMDMConfig(loginManager: loginManager)
        RegistrationState.shared.loginManager = loginManager
        RegistrationState.shared.registrationCompletion = completion
        RegistrationState.shared.isRegistrationInProgress = true
        RegistrationState.shared.registrationType = "device"
        self.isDeviceRegistrationFlow = true
       
        
        
        if loginManager.registrationToken != nil {
            logger.log("webloginlog: Device Registration started using Registration Token.")
            registerDevice(accessToken: "", userName: "")
            return
        }
        
        if !options.contains(.userInteractionEnabled) {
            logger.log("webloginlog: User interaction required for device registration. Proceed.")
            RegistrationState.shared.isRegistrationInProgress = false
            completion(.userInterfaceRequired)
            return
        }
        
        if loginManager.registrationToken == nil {
            logger.log("Device registration started using User Login.")
            loginManager.presentRegistrationViewController {
                error in

                if let error = error {
                    logger.error("webloginlog: \(error)")
                    RegistrationState.shared.isRegistrationInProgress = false
                    completion(.failed)
                    return
                }

                self.idpLogin(isSetupAssistant: options.contains(.setupAssistant),loginManager: loginManager)

                // completion(.userInterfaceRequired)



            }
        }
        
    }
    
    func idpLogin(isSetupAssistant: Bool, loginManager: ASAuthorizationProviderExtensionLoginManager) {
        logger.log("webloginlog: Starting IdP login")

        // Load ExtensionData directly
        let extensionData = loginManager.extensionData
        guard let baseURL = extensionData["BaseURL"] as? String else {
            logger.error("webloginlog: BaseURL not found in ExtensionData during idpLogin")
            RegistrationState.shared.isRegistrationInProgress = false
            if let completion = RegistrationState.shared.registrationCompletion {
                completion(.failed)
            }
            return
        }

        guard let clientID = extensionData["ClientID"] as? String else {
            logger.error("webloginlog: ClientID not found in ExtensionData during idpLogin")
            RegistrationState.shared.isRegistrationInProgress = false
            if let completion = RegistrationState.shared.registrationCompletion {
                completion(.failed)
            }
            return
        }

        var refreshToken : String?
        if isSetupAssistant {
            if let ssoTokens = loginManager.ssoTokens {
                refreshToken = ssoTokens[AnyHashable("refresh_token")] as? String
            }
        }

        RegistrationState.shared.accessToken = nil
        
        // Create PKCE code verifier and challenge
        let verifier = randomString(length: 64)
        let challenge = sha256Base64URL(verifier)
        
        // Store the verifier to use later when exchanging the code for a token
        RegistrationState.shared.pkceVerifier = verifier
        
        // Random state for anti-CSRF
        let state = UUID().uuidString
        
        // Build URL components
        var components = URLComponents(string: "\(baseURL)/protocol/openid-connect/auth")!
        
        components.queryItems = [
            URLQueryItem(name: "client_id", value: clientID),
            URLQueryItem(name: "response_type", value: "code"),
            URLQueryItem(name: "redirect_uri", value: "weblogin-sso://idp-login-redirect"),
            URLQueryItem(name: "scope", value: "openid profile"),
            URLQueryItem(name: "state", value: state),
            URLQueryItem(name: "code_challenge", value: challenge),
            URLQueryItem(name: "code_challenge_method", value: "S256"),
            // Optional extras:
            
            URLQueryItem(name: "prompt", value: "login")
        ]
        
        guard let authURL = components.url else {
            logger.error("Failed to construct Keycloak auth URL")
            RegistrationState.shared.isRegistrationInProgress = false
            RegistrationState.shared.registrationCompletion?(.failed)
            return
        }
        
        logger.debug("webloginlog: Presenting login page: \(authURL.absoluteString)")
        
        
        // new authentication:
        
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.1) {
            let clientRequestId = UUID().uuidString

            var signedTokenToSend = ""
            // Handle async nonce fetching if refresh token exists
            if let refreshToken = refreshToken {
                Task {
                    var request = URLRequest(url: authURL)

                    if let nonce = try? await self.getNonceFromIdp(clientRequestId: clientRequestId, loginManager: loginManager) {
                        let signedToken = self.signToken(token: refreshToken, tokenType: "refresh_token", loginManager: loginManager, nonce: nonce, clientId: clientRequestId)

                        if let signedToken = signedToken {
                            signedTokenToSend = signedToken
                            request.setValue("Bearer \(signedToken)", forHTTPHeaderField: "Platform-SSO-Authorization")
                            logger.debug("webloginlog: Added Platform-SSO-Authorization header with refresh token")
                        }
                    } else {
                        logger.error("webloginlog: Failed to fetch nonce for refresh token")
                    }

                    await MainActor.run {
                        self.startLogin(authURL: authURL, refreshToken: signedTokenToSend, loginManager: loginManager)
                    }
                }
            } else {
                self.startLogin(authURL: authURL, refreshToken: signedTokenToSend, loginManager: loginManager)
            }
        }
        
        
       // destroyRegistrationWebView()
        
        /*
         
        // old webview
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.1) {
            let clientRequestId = UUID().uuidString

            let configuration = WKWebViewConfiguration()
            configuration.preferences.javaScriptCanOpenWindowsAutomatically = true
            configuration.userContentController.add(self, name: "weblogin")
            configuration.websiteDataStore = WKWebsiteDataStore.nonPersistent()
            let webView = WKWebView(frame: self.webView.frame, configuration: configuration)
            webView.navigationDelegate = self
            webView.isInspectable = true
            self.registrationWebView = webView
            self.isMainViewHidden = false
            self.view.addSubview(webView)
            self.view.addSubview(self.overlayView)

            // Handle async nonce fetching if refresh token exists
            if let refreshToken = refreshToken {
                Task {
                    var request = URLRequest(url: authURL)

                    if let nonce = try? await self.getNonceFromIdp(clientRequestId: clientRequestId, loginManager: loginManager) {
                        let signedToken = self.signToken(token: refreshToken, tokenType: "refresh_token", loginManager: loginManager, nonce: nonce, clientId: clientRequestId)

                        if let signedToken = signedToken {
                            request.setValue("Bearer \(signedToken)", forHTTPHeaderField: "Platform-SSO-Authorization")
                            logger.debug("webloginlog: Added Platform-SSO-Authorization header with refresh token")
                        }
                    } else {
                        logger.error("webloginlog: Failed to fetch nonce for refresh token")
                    }

                    await MainActor.run {
                        webView.pageZoom = 0.8
                        webView.load(request)
                    }
                }
            } else {
                // No refresh token, load directly
                webView.pageZoom = 0.8

                webView.load(URLRequest(url: authURL))
            }
        }
         */
    }
    
    func destroyRegistrationWebView() {
        DispatchQueue.main.async {
            guard let webView = self.registrationWebView else { return }
            logger.log("webloginlog: destroyRegistrationWebView")
            webView.stopLoading()
            webView.navigationDelegate = nil
            webView.removeFromSuperview()
            self.overlayView.removeFromSuperview()

            self.registrationWebView = nil
        }
    }
    
    func randomString(length: Int) -> String {
        let characters = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~"
        return String((0..<length).compactMap { _ in characters.randomElement() })
    }
    
    func sha256Base64URL(_ input: String) -> String {
        let data = Data(input.utf8)
        let hash = SHA256.hash(data: data)
        let base64 = Data(hash).base64EncodedString()
        // Convert Base64 to Base64URL (RFC 7636)
        return base64
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }
    
    
    func registerDevice(accessToken: String, userName: String){
        guard let completion = RegistrationState.shared.registrationCompletion, let loginManager = RegistrationState.shared.loginManager
        else {
            logger.error("webloginlog: No loginManager and/or completion handler saved for device registration. Aborting.")
            return }

        // Load ExtensionData to get baseURL
        let extensionData = loginManager.extensionData
        guard let baseURLString = extensionData["BaseURL"] as? String else {
            logger.error("webloginlog: BaseURL not found in ExtensionData during device registration")
            completion(.failed)
            return
        }

        if loginManager.registrationToken == nil {
            RegistrationState.shared.accessToken = accessToken
            RegistrationState.shared.idpUsername = userName
        }
        let clientRequestId = UUID().uuidString
        do {
            loginManager.resetDeviceKeys()
        } catch {
            logger.error("webloginlog: Failed to reset device keys: \(error)")
        }
        
        
        guard let signingKey =  loginManager.key(for: .sharedDeviceSigning),
              let encryptionKey = loginManager.key(for: .sharedDeviceEncryption)
        else {
            logger.error("webloginlog: Failed to get device keys.")
            completion(.failed)
            return
        }
        
        guard let signingPublicKey = SecKeyCopyPublicKey(signingKey),
              let encryptionPublicKey = SecKeyCopyPublicKey(encryptionKey) else {
            logger.error("webloginlog: Failed to extract public keys.")
            completion(.failed)
            return
        }
        let signingKeyData = SecKeyCopyExternalRepresentation(signingPublicKey, nil)! as Data
        let encryptionKeyData = SecKeyCopyExternalRepresentation(encryptionPublicKey, nil)! as Data
        
        let signingKeyB64 = signingKeyData.base64EncodedString(options: [])
        let encryptionKeyB64 = encryptionKeyData.base64EncodedString(options: [])
        
        let signKeyId = computeKid(from: signingPublicKey)
        let encKeyId = computeKid(from: encryptionPublicKey)

        /* log the kids
        logger.log("webloginlog: Signing Key ID: \(signKeyId)")
        logger.log("webloginlog: Encryption Key ID: \(encKeyId)")
        */

        do {
            let config = configuration(loginManager: loginManager)

            let extensionData = loginManager.extensionData
            
            
            if let policy = biometricPolicyFromExtensionData(extensionData) {
                config.userSecureEnclaveKeyBiometricPolicy = policy
            }
             
            
            if let useKerberos = extensionData["FetchKerberosTGT"] {
               try config.setCustomLoginRequestBodyClaims(["fetch_kerberos_tgt": true])
            }
             
            
            try config.setCustomLoginRequestBodyClaims( ["signKeyId": signKeyId, "encKeyId": encKeyId])
            try config.setCustomRefreshRequestBodyClaims(["signKeyId": signKeyId, "encKeyId": encKeyId])
            
            try loginManager.saveLoginConfiguration(config)
            let savedAudience = loginManager.loginConfiguration?.audience ?? "no_audience_saved"
           
        }catch{
            let config = configuration(loginManager: loginManager)
            let token = config.tokenEndpointURL.absoluteString
            logger.error("webloginlog: Failed to save the configuration \(error). Token URL: \(token)")
        }
        
        var nonce = nil as UUID?
        Task { @MainActor in
            do {
                let nonceValue = try await getNonceFromIdp(clientRequestId: clientRequestId, loginManager: loginManager)
                let nonceString = nonceValue?.uuidString ?? "no value"
                logger.debug("webloginlog; Got nonce: \(nonceString)")
                nonce = nonceValue
            } catch {
                logger.error("webloginlog: Error fetching nonce: \(error)")
                completion(.failed)
                return
            }

            // POST to your registration endpoint
            guard let url = URL(string: baseURLString+"/psso/enroll" ) else {
                completion(.failed)
                return
            }
            
            let nonceData = nonce!.uuidString.lowercased().data(using: .utf8)!
            let nonceHash = SHA256.hash(data: nonceData)
            let nonceHashData = Data(nonceHash)
            let attestCertificate = try await loginManager.attestKey(ofType: .sharedDeviceSigning,  clientDataHash: nonceHashData)
            
            
            let attestationB64 = attestCertificate.compactMap { cert -> String? in
                guard let data = SecCertificateCopyData(cert) as Data? else { return nil }
                return data.base64EncodedString(options: [])
            }
            
            
            var request = URLRequest(url: url)
            request.httpMethod = "POST"
            request.setValue("application/json", forHTTPHeaderField: "Content-Type")
            request.setValue(clientRequestId, forHTTPHeaderField: "client-request-id")
            
            var registrationMethod : String
        
            switch loginManager.authenticationMethod {
            case .password:
                registrationMethod = "PASSWORD"
            case .userSecureEnclaveKey:
                registrationMethod = "SECURE_ENCLAVE"
            case .openID:
                registrationMethod = "OPENID"
            default:
                registrationMethod = "SECURE_ENCLAVE"
            }
            
            
            var params = [
                "DeviceSigningKey": signingKeyB64,
                "DeviceEncryptionKey": encryptionKeyB64,
                "SignKeyID": signKeyId,
                "EncKeyID": encKeyId,
                "nonce" : nonce!.uuidString.lowercased(),
                "attestation" : attestationB64,
                "registrationMethod" : registrationMethod
            ]
            
            if loginManager.registrationToken != nil {
                logger.log("webloginlog: using Registration Token for device registration.")
                params["registrationToken"] = loginManager.registrationToken
                
            } else {
                logger.log("webloginlog: using Access Token for device registration.")
                params["accessToken"] = accessToken
            }
            
            
            let jsonBody = try JSONSerialization.data(withJSONObject: params, options: [])
            request.httpBody = jsonBody
            
            let UrlString = url.absoluteString
            logger.debug("webloginlog: Sending registration to \(UrlString)")
            
            URLSession.shared.dataTask(with: request) { data, response, error in
                if let httpResponse = response as? HTTPURLResponse,
                   (200...299).contains(httpResponse.statusCode) || httpResponse.statusCode == 409 {
                    logger.log("webloginlog: Device successfully registered.")
                    completion(.success)
                    
                    RegistrationState.shared.clear()
                    return
                } else {
                    let responseHTTP =  response as? HTTPURLResponse
                    let code = responseHTTP?.statusCode ?? 0
                    logger.error("webloginlog: Error was \(code)")
                    logger.error("webloginlog: Device Registration failed: \(error?.localizedDescription ?? "unknown")")
                    completion(.failed)
                    RegistrationState.shared.clear()
                    return
                }
            }.resume()
            
        }
        
    }
    
    func registerUser(accessToken: String){
        guard let loginManager = RegistrationState.shared.loginManager, let completion = RegistrationState.shared.registrationCompletion else {
            logger.error("webloginlog: No Login Manager or Registration Completion")
            //self.persistLog("webloginlog: No login manager or registration completion on registerUser. ")

            RegistrationState.shared.isRegistrationInProgress = false

            return }

        logger.log("webloginlog: Begin User registration")
        //self.persistLog("webloginlog: beginUserRegistration is running")


        // Load ExtensionData to get baseURL
        let extensionData = loginManager.extensionData
        guard let baseURLString = extensionData["BaseURL"] as? String else {
            logger.error("webloginlog: BaseURL not found in ExtensionData during user registration")
            RegistrationState.shared.isRegistrationInProgress = false

            completion(.failed)
            return
        }

        guard let userName = RegistrationState.shared.idpUsername else {
            logger.error("webloginlog: No username found.")
            RegistrationState.shared.isRegistrationInProgress = false
            completion(.failed)
            return
        }
        
        
        
        
        
        logger.log("webloginlog: User being registered is: \(userName)")
        
        let config = ASAuthorizationProviderExtensionUserLoginConfiguration.init(loginUserName: userName)
        config.loginUserName = userName
        
        do {
            try loginManager.saveUserLoginConfiguration(config)
            
        }catch{
            
            logger.error("webloginlog: Failed to save the configuration \(error).")
           // self.persistLog("webloginlog: Failed to save user login configuration. \(error). ")

            RegistrationState.shared.isRegistrationInProgress = false
            completion(.failed)
            return
        }
        
        if loginManager.authenticationMethod == .password {
            let audience = loginManager.loginConfiguration?.audience
            logger.log("webloginlog: The registration method is Password.")

            logger.log("webloginlog: The audience in user registration is: \(audience as NSObject?)")
            let userDeviceSigning = loginManager.key(for: .userDeviceSigning)
            RegistrationState.shared.isRegistrationInProgress = false
            completion(.success)
            return
        }
        
        if #available(macOS 27.0, *) {
            if loginManager.authenticationMethod == .openID {
                let audience = loginManager.loginConfiguration?.audience
                logger.log("webloginlog: The registration method is OPENID.")
                
                logger.log("webloginlog: The audience in user registration is: \(audience as NSObject?)")
                let userDeviceSigning = loginManager.key(for: .userDeviceSigning)
                RegistrationState.shared.isRegistrationInProgress = false
                completion(.success)
                return
            }
        }
        logger.log("webloginlog: The registration method is Secure Enclave.")

        //self.persistLog("webloginlog: The registration method is Secure Enclave")

        
        loginManager.resetUserSecureEnclaveKey()
        guard let userKey = loginManager.key(for: .userSecureEnclaveKey) else {
            logger.error("webloginlog: No user key found.")
            RegistrationState.shared.isRegistrationInProgress = false

            completion(.failed)
            return
        }

        guard let userPublicKey = SecKeyCopyPublicKey(userKey) else {
                logger.error("webloginlog: Can't export the public key for the user.")
                RegistrationState.shared.isRegistrationInProgress = false

                completion(.failed)
                return
                
            }
    
       
        let userKeyId = computeKid(from: userPublicKey)
        let userKeyData = SecKeyCopyExternalRepresentation(userPublicKey, nil)! as Data
        let userKeyB64 = userKeyData.base64EncodedString(options: [])
        
        
        logger.debug("webloginlog: username registered from idp is \(userName)")
        
      
        
        var nonce = nil as UUID?
        let clientRequestId = UUID().uuidString
        Task { @MainActor in
            do {
                let nonceValue = try await getNonceFromIdp(clientRequestId: clientRequestId, loginManager: loginManager)
                logger.debug("webloginlog; Got nonce: \(nonceValue!.uuidString)")
                nonce = nonceValue
                //self.persistLog("webloginlog: Nonce obtained.")

            } catch {
                logger.debug("webloginlog: Error fetching nonce: \(error)")
                //self.persistLog("webloginlog: Error fetching nonce: \(error)")

                RegistrationState.shared.isRegistrationInProgress = false

                completion(.failed)
                return
            }
            
            //persistLog("The nonce is \(nonce!.uuidString)")
            
            let nonceData = nonce!.uuidString.lowercased().data(using: .utf8)!
            let nonceHash = SHA256.hash(data: nonceData)
            let nonceHashData = Data(nonceHash)
            
            
            let keyType = loginManager.authenticationMethod == .password ? ASAuthorizationProviderExtensionKeyType.userDeviceSigning : ASAuthorizationProviderExtensionKeyType.userSecureEnclaveKey
            
            //persistLog("Will attempt to get an attestation key")
            let attestCertificate = try await loginManager.attestKey(ofType: keyType,  clientDataHash: nonceHashData)
            //persistLog("An attestation key was obtained.")
            let attestationB64 = attestCertificate.compactMap { cert -> String? in
                guard let data = SecCertificateCopyData(cert) as Data? else {
                    //self.persistLog("webloginlog: Error obtaining attestation data")
                    completion(.failed)
                    return nil }
                return data.base64EncodedString(options: [])
            }

            //persistLog("Attestation data was obtained.")
            logger.debug("webloginlog: user attestation: \(attestationB64)")

            // POST to your registration endpoint
            guard let url = URL(string: baseURLString+"/psso/userenroll" ) else {
                //self.persistLog("webloginlog: Error creating URL")

                completion(.failed)
                return
            }

            
            var request = URLRequest(url: url)
            request.httpMethod = "POST"
            request.setValue("application/json", forHTTPHeaderField: "Content-Type")
            request.setValue(clientRequestId, forHTTPHeaderField: "client-request-id")
            
            let params = [
                "userKey": userKeyB64,
                "userKeyId": userKeyId,
                "nonce" : nonce!.uuidString.lowercased(),
                "attestation" : attestationB64,
                "accessToken" : accessToken
            ]
            
            let jsonBody = try JSONSerialization.data(withJSONObject: params, options: [])
            request.httpBody = jsonBody
            
            
            let UrlString = url.absoluteString
            logger.debug("webloginlog: Sending user registration to \(UrlString)")
            
            URLSession.shared.dataTask(with: request) { data, response, error in
                if let httpResponse = response as? HTTPURLResponse,
                   (200...299).contains(httpResponse.statusCode) || httpResponse.statusCode == 409 {
                    completion(.success)
                    RegistrationState.shared.clear()
                    RegistrationState.shared.isRegistrationInProgress = false

                    return
                } else {
                    let responseHTTP =  response as? HTTPURLResponse
                    let code = responseHTTP?.statusCode ?? 0
                    logger.error("webloginlog: Error was \(code)")
                    logger.error("webloginlog: User Registration failed: \(error?.localizedDescription ?? "unknown")")
                    //self.persistLog("webloginlog: Problem with user registration: \(error?.localizedDescription ?? "unknown")")

                    completion(.failed)
                    RegistrationState.shared.clear()
                    RegistrationState.shared.isRegistrationInProgress = false

                    return
                }
            }.resume()
            
            
            
        }
        
        
    }
    
    func registrationDidComplete() {
        
        logger.debug("webloginlog: Registration Did complete done.")

        
    }
    
    func supportedGrantTypes() -> ASAuthorizationProviderExtensionSupportedGrantTypes {
        if #available(macOS 27.0, *) {
            return [.password, .jwtBearer, .tokenExchange ]
        } else {
            return [.password, .jwtBearer]
        }
    }
    
    func protocolVersion() -> ASAuthorizationProviderExtensionPlatformSSOProtocolVersion {
        return .version2_0
        
    }
    
    func readSystemManagedPreference<T>(forKey key: String, inDomain domain: String) -> T? {
        let prefs = CFPreferencesCopyAppValue(key as CFString, domain as CFString)
        return prefs as? T
    }
    
    func profilePictureForUser(
        using loginManager: ASAuthorizationProviderExtensionLoginManager,
        completion: @escaping (Data) -> Void
    ) {
      
        logger.log("webloginlog: Getting profile picture of the user")
        let claimName = (loginManager.extensionData["ProfilePictureURLClaim"] as? String) ?? "picture"
                        
        let claims = (loginManager.ssoTokens?["id_token"] as? String).flatMap { decodeJWT($0) }

        var pictureURL: URL?
        if !claimName.isEmpty, let urlString = claims?[claimName] as? String {
            pictureURL = URL(string: urlString)
        }

        if pictureURL == nil {
            pictureURL = alternativePictureURL(using: loginManager, claims: claims)
        }

        guard let url = pictureURL else {
            logger.error("webloginlog: No picture to synchronize. No claim and no alternative picture URL found.")
            returnPicture(with: Data(), completion: completion)
            return
        }

        var request = URLRequest(url: url)


        URLSession.shared.dataTask(with: request) { data, response, error in

            guard
                error == nil,
                let http = response as? HTTPURLResponse,
                (200..<300).contains(http.statusCode),
                let data
            else {
                logger.error("webloginlog: Error downloading profile picture")
                self.returnPicture(with: Data(), completion: completion)
                //completion(Data())
                return
            }

            // JPEG magic number (FF D8 FF)
            if data.starts(with: [0xFF, 0xD8, 0xFF]) {
                logger.log("webloginlog: JPEG picture found.")
                self.returnPicture(with: data, completion: completion)
                //completion(data)
                return
            }

            guard
                let image = NSImage(data: data),
                let jpegData = image.jpegData()
            else {
                logger.error("webloginlog: Picture couldn't be converted.")
                self.returnPicture(with: Data(), completion: completion)
                //completion(Data())
                return
            }
            logger.log("webloginlog: profile picture successfully converted to JPEG.")

            
            self.returnPicture(with: jpegData, completion: completion)

        }.resume()
    }
 
    /// Builds <AlternativePictureBaseURL>/<username>.jpg, or nil if the key or the username is missing.
    func alternativePictureURL(
        using loginManager: ASAuthorizationProviderExtensionLoginManager,
        claims: [String: Any]?
    ) -> URL? {
        guard
            let baseURLString = loginManager.extensionData["AlternativePictureBaseURL"] as? String,
            let baseURL = URL(string: baseURLString)
        else { return nil }

        // loginUserName may not be set yet, e.g. during Setup Assistant
        var username = loginManager.userLoginConfiguration?.loginUserName ?? ""
        if username.isEmpty {
            username = claims?["preferred_username"] as? String ?? ""
        }

        guard !username.isEmpty else {
            logger.error("webloginlog: No username available for the alternative picture URL.")
            return nil
        }

        logger.log("webloginlog: No picture claim found. Trying the alternative picture URL.")
        return baseURL.appendingPathComponent("\(username).jpg")
    }

    func returnPicture(with data: Data, completion: @escaping (Data) -> Void) {
        DispatchQueue.main.async {
            completion(data)
        }
    }
    
    func doSilentUserRegistration(refresh_token: String, loginManager: ASAuthorizationProviderExtensionLoginManager){
       // persistLog("webloginlog: Silent user registration started")

        let base_url = loginManager.extensionData["BaseURL"] as? String ?? "fallback-baseURL"
        let clientID  = loginManager.extensionData["ClientID"] as? String ?? "psso"
        
        let url = URL(string: "\(base_url)/protocol/openid-connect/token")!
        
        let fail = {
            RegistrationState.shared.isRegistrationInProgress = false
            RegistrationState.shared.registrationCompletion?(.userInterfaceRequired)
        }

        var request = URLRequest(url: url)
        request.httpMethod = "POST"
        request.setValue("application/x-www-form-urlencoded", forHTTPHeaderField: "Content-Type")
        
        let body: [String: Any] = [
            "refresh_token": refresh_token,
            "grant_type" : "refresh_token",
            "client_id" : clientID
        ]

        request.httpBody = body
            .map { "\($0.key)=\(($0.value as AnyObject).addingPercentEncoding(withAllowedCharacters: .urlQueryAllowed) ?? "")" }
                .joined(separator: "&")
                .data(using: .utf8)
        
        
        URLSession.shared.dataTask(with: request) { data, response, error in

                if let error = error {
                    logger.error("webloginlog: Error on HTTP request for access token: \(error.localizedDescription).")
                    //self.persistLog("webloginlog: Error on HTTP request for access token.\(error.localizedDescription) ")

                    //self.idpLogin(isSetupAssistant: true, loginManager: loginManager)
                    fail()
                    return
                }

                guard let httpResponse = response as? HTTPURLResponse else {
                   logger.error("webloginlog: Response was not successfull.")
                    //self.persistLog("webloginlog: Response was not successfull. ")

                  // self.idpLogin(isSetupAssistant: true, loginManager: loginManager)
                    fail()
                   return
               }
                guard let data = data else {
                    logger.error("webloginlog: no data returned from access token request.")
                    //self.idpLogin(isSetupAssistant: true, loginManager: loginManager)
                    fail()
                    return
                }

                do {
                    let newData = String(decoding: data, as: UTF8.self)
                    
                    guard
                            let json = try JSONSerialization.jsonObject(with: data) as? [String: Any],
                            let accessToken = json["access_token"] as? String,
                            let access_token = self.decodeJWT(accessToken),
                            let idpUsername = access_token["preferred_username"] as? String
                                
                        else {
                            logger.log("webloginlog: Token response did not contain an access_token.")
                            //self.idpLogin(isSetupAssistant: true, loginManager: loginManager)
                            fail()
                            return
                        }

                    RegistrationState.shared.idpUsername = idpUsername
                    //self.persistLog("webloginlog: Calling register user. ")

                    self.registerUser(accessToken: accessToken )
                    return
                    
                } catch {
                    logger.error("webloginlog: Error decoding access token: \(error.localizedDescription).")
                    fail()
                    //self.idpLogin(isSetupAssistant: true, loginManager: loginManager)
                    return

                }

            }.resume()

    }

}

/// The login window is shown while another process (AppSSOAgent) is frontmost,
/// so this app is not active and its window is not key. Without this, AppKit
/// spends the user's first click activating us instead of delivering it to the
/// page, and every button needs to be clicked twice.
final class FirstMouseWebView: WKWebView {
    override func acceptsFirstMouse(for event: NSEvent?) -> Bool { true }
}




